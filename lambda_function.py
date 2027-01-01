"""
IAM / 用户操作变更 -> 飞书(Lark) 实时通知

事件来源: CloudTrail -> EventBridge -> 本 Lambda ->  Webhook
运行时:   Python 3.12 (仅标准库, 无需打包依赖)

所有过滤规则通过环境变量配置。
"""
import base64
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


# --------------------------------------------------------------------------- #
# 环境变量
# --------------------------------------------------------------------------- #
def _list(name, default=""):
    raw = os.environ.get(name, default)
    return [x.strip() for x in raw.split(",") if x.strip()]


def _bool(name, default="false"):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


DEFAULT_HIGH_RISK = (
    "CreateUser,DeleteUser,CreateLoginProfile,UpdateLoginProfile,DeleteLoginProfile,"
    "CreateAccessKey,UpdateAccessKey,"
    "AttachUserPolicy,PutUserPolicy,AttachGroupPolicy,PutGroupPolicy,AddUserToGroup,"
    "AttachRolePolicy,PutRolePolicy,UpdateAssumeRolePolicy,CreateRole,"
    "CreatePolicyVersion,SetDefaultPolicyVersion,"
    "DeactivateMFADevice,DeleteVirtualMFADevice,"
    "UpdateAccountPasswordPolicy,DeleteAccountPasswordPolicy,"
    "CreateSAMLProvider,UpdateSAMLProvider,CreateOpenIDConnectProvider,"
    "StopLogging,DeleteTrail,UpdateTrail,PutEventSelectors"
)

DEFAULT_READONLY_PREFIXES = "Get,List,Describe,Head,Lookup,BatchGet,Search,Generate,Simulate,Decode"

CONFIG = {
    # 飞书
    "webhook": os.environ.get("LARK_WEBHOOK_URL", ""),
    "secret": os.environ.get("LARK_SECRET", ""),
    # 展示
    "account_alias": os.environ.get("ACCOUNT_ALIAS", ""),
    "tz": os.environ.get("DISPLAY_TIMEZONE", "Asia/Shanghai"),
    "mention_all_high_risk": _bool("MENTION_ALL_ON_HIGH_RISK"),
    # 过滤 —— 身份类型白名单 (默认只通知 IAM 用户 + 根账号; "*" = 不限制)
    "allowed_types": set(_list("ALLOWED_IDENTITY_TYPES", "IAMUser,Root")),
    "allow_roles": [p.lower() for p in _list("ALLOW_ROLE_PATTERNS")],
    "ignore_ak_calls": _bool("IGNORE_ACCESS_KEY_CALLS"),
    # 过滤 —— 自动化用户
    "ignore_principals": [p.lower() for p in _list("IGNORE_PRINCIPALS")],
    "ignore_user_agents": [p.lower() for p in _list("IGNORE_USER_AGENTS")],
    "ignore_source_ips": _list("IGNORE_SOURCE_IPS"),
    "ignore_aws_service": _bool("IGNORE_AWS_SERVICE_CALLS", "true"),
    # 过滤 —— 事件
    "include_sources": [s.lower() for s in _list("INCLUDE_EVENT_SOURCES")],
    "ignore_events": [e.lower() for e in _list("IGNORE_EVENT_NAMES")],
    "only_write": _bool("ONLY_WRITE_EVENTS", "true"),
    "readonly_prefixes": _list("READONLY_PREFIXES", DEFAULT_READONLY_PREFIXES),
    "notify_failed": _bool("NOTIFY_FAILED_CALLS", "true"),
    "always_root": _bool("ALWAYS_NOTIFY_ROOT", "true"),
    "high_risk": {e.lower() for e in _list("HIGH_RISK_EVENTS", DEFAULT_HIGH_RISK)},
    "only_high_risk": _bool("ONLY_HIGH_RISK"),
    # 调试
    "dry_run": _bool("DRY_RUN"),
    "max_param_len": int(os.environ.get("MAX_PARAM_LENGTH", "800")),
}

_IP_NETS = []
for _c in CONFIG["ignore_source_ips"]:
    try:
        _IP_NETS.append(ipaddress.ip_network(_c, strict=False))
    except ValueError:
        logger.warning("IGNORE_SOURCE_IPS 中的无效 CIDR: %s", _c)


# --------------------------------------------------------------------------- #
# 身份解析
# --------------------------------------------------------------------------- #
def principal_candidates(ui):
    """返回可用于匹配的身份字符串集合 (用户名/角色名/会话名/ARN)。"""
    c = set()
    for k in ("userName", "arn", "principalId", "accountId"):
        if ui.get(k):
            c.add(str(ui[k]))
    issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    for k in ("userName", "arn"):
        if issuer.get(k):
            c.add(str(issuer[k]))
    arn = ui.get("arn") or ""
    # arn:aws:sts::123:assumed-role/RoleName/SessionName
    if ":assumed-role/" in arn:
        parts = arn.split(":assumed-role/", 1)[1].split("/")
        c.update(p for p in parts if p)
    if ui.get("invokedBy"):
        c.add(ui["invokedBy"])
    return {x.lower() for x in c}


def display_principal(ui):
    t = ui.get("type", "")
    if t == "Root":
        return "ROOT 根账号"
    if t == "IAMUser":
        return f"IAMUser: {ui.get('userName', '')}"
    if t == "AssumedRole":
        arn = ui.get("arn", "")
        tail = arn.split(":assumed-role/", 1)[-1] if ":assumed-role/" in arn else arn
        return f"AssumedRole: {tail}"
    if t == "AWSService":
        return f"AWSService: {ui.get('invokedBy', '')}"
    if t == "IdentityCenterUser":
        return f"SSO User: {ui.get('userName') or ui.get('principalId', '')}"
    return f"{t}: {ui.get('userName') or ui.get('arn') or ui.get('principalId', '')}"


# --------------------------------------------------------------------------- #
# 过滤
# --------------------------------------------------------------------------- #
def _match_any(values, patterns):
    for v in values:
        for p in patterns:
            if fnmatch.fnmatchcase(v, p):
                return p
    return None


def is_readonly(detail):
    if "readOnly" in detail and detail["readOnly"] is not None:
        return bool(detail["readOnly"])
    name = detail.get("eventName", "")
    return any(name.startswith(p) for p in CONFIG["readonly_prefixes"])


def is_failed(detail):
    if detail.get("errorCode"):
        return True
    resp = detail.get("responseElements") or {}
    return isinstance(resp, dict) and resp.get("ConsoleLogin") == "Failure"


def should_skip(detail):
    """返回 None 表示需要通知; 返回字符串表示跳过原因。"""
    ui = detail.get("userIdentity") or {}
    name = detail.get("eventName", "")
    source = (detail.get("eventSource") or "").lower()
    is_root = ui.get("type") == "Root"

    if is_root and CONFIG["always_root"]:
        return None  # 根账号操作永不过滤

    # 身份类型白名单: 角色 (AssumedRole) / AWS 服务 / 联合身份 默认全部跳过
    utype = ui.get("type", "")
    allowed = CONFIG["allowed_types"]
    if allowed and "*" not in allowed and utype not in allowed:
        role_ok = (utype == "AssumedRole" and CONFIG["allow_roles"]
                   and _match_any(principal_candidates(ui), CONFIG["allow_roles"]))
        if not role_ok:
            return f"身份类型 {utype or '未知'} 不在 ALLOWED_IDENTITY_TYPES"

    # IAM 用户用长期 AccessKey (AKIA 开头) 调用 = 脚本/程序, 可选跳过
    if (CONFIG["ignore_ak_calls"] and utype == "IAMUser"
            and str(ui.get("accessKeyId", "")).startswith("AKIA")):
        return f"IAM 用户长期 AccessKey 调用 (IGNORE_ACCESS_KEY_CALLS): {ui.get('accessKeyId')}"

    if CONFIG["include_sources"] and source not in CONFIG["include_sources"]:
        return f"eventSource 不在白名单: {source}"

    if name.lower() in CONFIG["ignore_events"]:
        return f"事件名被忽略: {name}"

    if CONFIG["only_write"] and is_readonly(detail) and name != "ConsoleLogin":
        return f"只读事件: {name}"

    if is_failed(detail) and not CONFIG["notify_failed"]:
        return "失败调用且 NOTIFY_FAILED_CALLS=false"

    if CONFIG["ignore_aws_service"] and (ui.get("type") == "AWSService" or ui.get("invokedBy", "").endswith(".amazonaws.com")):
        return f"AWS 服务代调用: {ui.get('invokedBy', '')}"

    hit = _match_any(principal_candidates(ui), CONFIG["ignore_principals"])
    if hit:
        return f"自动化身份命中 IGNORE_PRINCIPALS: {hit}"

    ua = (detail.get("userAgent") or "").lower()
    if ua:
        hit = _match_any([ua], CONFIG["ignore_user_agents"])
        if hit:
            return f"UserAgent 命中 IGNORE_USER_AGENTS: {hit}"

    ip = detail.get("sourceIPAddress") or ""
    if _IP_NETS and ip:
        try:
            addr = ipaddress.ip_address(ip)
            for net in _IP_NETS:
                if addr in net:
                    return f"来源 IP 命中 IGNORE_SOURCE_IPS: {net}"
        except ValueError:
            pass  # 例如 "iam.amazonaws.com" 这种非 IP

    if CONFIG["only_high_risk"] and name.lower() not in CONFIG["high_risk"]:
        return f"非高危事件且 ONLY_HIGH_RISK=true: {name}"

    return None


# --------------------------------------------------------------------------- #
# 飞书卡片
# --------------------------------------------------------------------------- #
def fmt_time(iso):
    try:
        dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if ZoneInfo:
            dt = dt.astimezone(ZoneInfo(CONFIG["tz"]))
        return dt.strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return iso or "-"


def summarize_target(detail):
    """从请求参数中提取被操作对象, 方便一眼看到 '对谁做了什么'。"""
    rp = detail.get("requestParameters") or {}
    if not isinstance(rp, dict):
        return "-"
    keys = ("userName", "roleName", "groupName", "policyArn", "policyName",
            "accessKeyId", "serialNumber", "instanceProfileName", "name", "trailName")
    parts = [f"{k}={rp[k]}" for k in keys if rp.get(k)]
    return ", ".join(parts) or "-"


def _esc(s):
    return str(s).replace("<", "&lt;").replace(">", "&gt;")


def build_card(detail, account, region):
    ui = detail.get("userIdentity") or {}
    name = detail.get("eventName", "-")
    source = detail.get("eventSource", "-")
    failed = is_failed(detail)
    is_root = ui.get("type") == "Root"
    high = name.lower() in CONFIG["high_risk"] or is_root

    if is_root or (high and not failed):
        color, level = "red", "🔴 高危"
    elif failed:
        color, level = "orange", "🟠 失败/拒绝"
    else:
        color, level = "blue", "🔵 变更"

    mfa = ((ui.get("sessionContext") or {}).get("attributes") or {}).get("mfaAuthenticated")
    acct = f"{account} ({CONFIG['account_alias']})" if CONFIG["account_alias"] else account

    result = "成功"
    if detail.get("errorCode"):
        result = f"{detail.get('errorCode')}: {detail.get('errorMessage', '')}"
    elif name == "ConsoleLogin":
        result = (detail.get("responseElements") or {}).get("ConsoleLogin", "-")

    params = json.dumps(detail.get("requestParameters") or {}, ensure_ascii=False, default=str)
    if len(params) > CONFIG["max_param_len"]:
        params = params[: CONFIG["max_param_len"]] + " ...(截断)"

    event_id = detail.get("eventID", "")
    ct_region = detail.get("awsRegion") or region or "us-east-1"
    ct_link = f"https://{ct_region}.console.aws.amazon.com/cloudtrailv2/home?region={ct_region}#/events/{event_id}"

    fields = [
        ("账号", acct),
        ("操作人", display_principal(ui)),
        ("操作", f"{source.split('.')[0]}:{name}"),
        ("对象", summarize_target(detail)),
        ("结果", result),
        ("时间", fmt_time(detail.get("eventTime", ""))),
        ("区域", ct_region),
        ("来源 IP", detail.get("sourceIPAddress", "-")),
        ("MFA", mfa if mfa is not None else "-"),
        ("UserAgent", (detail.get("userAgent") or "-")[:120]),
    ]
    md = "\n".join(f"**{k}**：{_esc(v)}" for k, v in fields)

    elements = [
        {"tag": "div", "text": {"tag": "lark_md", "content": md}},
        {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**请求参数**\n```\n{_esc(params)}\n```"}},
        {"tag": "action", "actions": [{
            "tag": "button",
            "text": {"tag": "plain_text", "content": "在 CloudTrail 中查看"},
            "type": "default",
            "url": ct_link,
        }]},
    ]
    if high and CONFIG["mention_all_high_risk"]:
        elements.insert(0, {"tag": "div", "text": {"tag": "lark_md", "content": "<at id=all></at>"}})

    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": color,
            "title": {"tag": "plain_text", "content": f"{level} | AWS {name} | {display_principal(ui)}"[:100]},
        },
        "elements": elements,
    }


def lark_sign(secret, ts):
    string_to_sign = f"{ts}\n{secret}"
    digest = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def send_to_lark(card, retries=3):
    body = {"msg_type": "interactive", "card": card}
    if CONFIG["secret"]:
        ts = str(int(time.time()))
        body["timestamp"] = ts
        body["sign"] = lark_sign(CONFIG["secret"], ts)

    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    last_err = None
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(
            CONFIG["webhook"], data=data,
            headers={"Content-Type": "application/json; charset=utf-8"}, method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                result = json.loads(resp.read().decode("utf-8") or "{}")
            code = result.get("code", result.get("StatusCode", 0))
            if code == 0:
                return result
            last_err = f"Lark 返回错误: {result}"
            # 11232 = 发送频率超限, 退避重试; 其它错误(签名/关键词)重试无意义
            if code != 11232:
                break
        except (urllib.error.URLError, TimeoutError) as e:
            last_err = f"请求异常: {e}"
        time.sleep(attempt)
    raise RuntimeError(last_err)


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #
def lambda_handler(event, context):
    detail = event.get("detail") or {}
    if not detail.get("eventName"):
        logger.info("非 CloudTrail 事件, 忽略: %s", json.dumps(event)[:500])
        return {"status": "ignored"}

    reason = should_skip(detail)
    brief = {
        "eventID": detail.get("eventID"),
        "eventName": detail.get("eventName"),
        "principal": display_principal(detail.get("userIdentity") or {}),
    }
    if reason:
        logger.info("SKIP %s | %s", json.dumps(brief, ensure_ascii=False), reason)
        return {"status": "skipped", "reason": reason}

    card = build_card(detail, event.get("account", detail.get("recipientAccountId", "-")), event.get("region"))

    if CONFIG["dry_run"] or not CONFIG["webhook"]:
        logger.info("DRY_RUN %s\n%s", json.dumps(brief, ensure_ascii=False), json.dumps(card, ensure_ascii=False))
        return {"status": "dry_run"}

    # 抛出异常 -> Lambda 异步调用重试(默认 2 次), 仍失败则投递到配置的 SQS DLQ, 不会静默丢失
    send_to_lark(card)
    logger.info("SENT %s", json.dumps(brief, ensure_ascii=False))
    return {"status": "sent"}
