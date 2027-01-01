#!/usr/bin/env bash
# IAM 用户变更 -> Lark 通知, AWS CloudShell 一键部署
#
#   bash deploy.sh             部署 / 更新 (可重复执行)
#   bash deploy.sh test        只发送一条测试卡片
#   bash deploy.sh uninstall   卸载 (保留 CloudTrail Trail 和日志 S3 桶)
set -euo pipefail

# IAM 是全局服务, 它的 CloudTrail 事件只投递到 us-east-1, 所以区域固定。
REGION=us-east-1
export AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION AWS_PAGER=""

NAME=iam-user-change-lark
RULE=$NAME
FWD_RULE=$NAME-forward
FWD_ROLE=$NAME-forward
ROLE=$NAME-lambda
DLQ=$NAME-dlq
LOG_GROUP=/aws/lambda/$NAME
TRAIL=iam-user-change-trail
WEBHOOK_PREFIX=https://open.larksuite.com/open-apis/bot/v2/hook/

cd "$(dirname "${BASH_SOURCE[0]}")"
umask 077
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '    \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '\n\033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# 资源存在返回 0, 不存在返回 1; 其它错误 (如权限不足) 直接终止, 避免误判成"不存在"。
exists() {
  local err
  if err=$("$@" 2>&1 >/dev/null); then return 0; fi
  if grep -qE 'NotFound|NoSuchEntity|NonExistentQueue|QueueDoesNotExist|\(404\)' <<<"$err"; then return 1; fi
  die "执行失败: ${*:1:3}
$err"
}

confirm() {  # confirm "问题" y|n
  local a
  read -rp "    $1 [$([[ $2 == y ]] && echo Y/n || echo y/N)] " a || true
  [[ ${a:-$2} =~ ^[Yy] ]]
}

# Lambda 刚创建/更新后有短暂的 Pending 状态
wait_fn() {
  aws lambda wait function-active-v2 --function-name "$NAME" 2>/dev/null || aws lambda wait function-active --function-name "$NAME"
  aws lambda wait function-updated --function-name "$NAME"
}

enabled_regions() {
  aws ec2 describe-regions --query 'Regions[].RegionName' --output text | tr '\t' '\n' | grep -vx "$REGION"
}

# --------------------------------------------------------------------------- #
preflight() {
  command -v aws >/dev/null || die "找不到 aws 命令, 请在 AWS CloudShell 中运行"
  command -v python3 >/dev/null || die "找不到 python3"
  local who
  who=$(aws sts get-caller-identity --query '[Account,Arn]' --output text) || die "无法获取当前 AWS 身份"
  read -r ACCOUNT CALLER <<<"$who"
  [[ $CALLER == arn:aws:* ]] || die "只支持 AWS 全球区, 当前身份: $CALLER"
  step "AWS 账号 $ACCOUNT"
  ok "当前身份: $CALLER"
  ok "部署区域: $REGION"
}

# --------------------------------------------------------------------------- #
# Lambda 环境变量: 首次部署写入, 重复部署时保留你在控制台改过的过滤规则
# --------------------------------------------------------------------------- #
collect_config() {
  step "Lark 配置"
  echo '{}' >"$TMP/env-old.json"
  FIRST=1
  if exists aws lambda get-function --function-name "$NAME"; then
    FIRST=0
    aws lambda get-function-configuration --function-name "$NAME" \
      --query 'Environment.Variables || `{}`' --output json >"$TMP/env-old.json"
  fi

  local input secret="" roles="" alias=""
  while :; do
    if ((FIRST)); then
      echo "    请输入 Lark 机器人 Webhook (完整地址, 或只输入 .../hook/ 后面的部分)"
    else
      echo "    请输入新的 Lark Webhook, 直接回车则沿用现有地址"
    fi
    read -rp "    > " input || die "没有读到输入"
    input=$(tr -d '[:space:]' <<<"$input")
    if [[ -z $input ]] && ! ((FIRST)); then break; fi
    [[ $input == https://* ]] || input=$WEBHOOK_PREFIX$input
    if [[ $input =~ ^https://open\.(larksuite\.com|feishu\.cn)/open-apis/bot/v2/hook/[A-Za-z0-9_-]{8,}$ ]]; then break; fi
    warn "地址格式不对, 应类似 ${WEBHOOK_PREFIX}xxxxxxxx-xxxx-..."
  done

  if [[ -n $input ]]; then
    echo "    如果机器人开启了「签名校验」, 请输入密钥 (输入不回显), 没开启直接回车"
    read -rsp "    > " secret || true
    echo
  fi

  if ((FIRST)); then
    alias=$(aws iam list-account-aliases --query 'AccountAliases[0]' --output text 2>/dev/null || true)
    [[ $alias == None ]] && alias=""
    if [[ $CALLER == *:assumed-role/AWSReservedSSO_* ]]; then
      warn "你是通过 IAM Identity Center (SSO) 登录的。默认只通知 IAM 用户和根账号的操作, SSO 用户的操作不会通知。"
      if confirm "把 SSO 用户的操作也纳入通知?" y; then roles='awsreservedsso_*'; fi
    fi
  fi

  INPUT=$input SECRET=$secret ROLES=$roles ALIAS=$alias FIRST=$FIRST python3 - "$TMP" <<'PY'
import json, os, sys
d = sys.argv[1]
e = os.environ
env = json.load(open(d + "/env-old.json"))
if e["FIRST"] == "1":
    env.update(ALLOWED_IDENTITY_TYPES="IAMUser,Root", DISPLAY_TIMEZONE="Asia/Shanghai")
    if e["ROLES"]:
        env["ALLOW_ROLE_PATTERNS"] = e["ROLES"]
    if e["ALIAS"]:
        env["ACCOUNT_ALIAS"] = e["ALIAS"]
if e["INPUT"]:
    env["LARK_WEBHOOK_URL"] = e["INPUT"]
    env.pop("LARK_SECRET", None)
    if e["SECRET"]:
        env["LARK_SECRET"] = e["SECRET"]
json.dump({"Variables": env}, open(d + "/env.json", "w"), ensure_ascii=False)
PY
  ok "配置已读取"

  echo "    控制台登录事件分散在多个区域, 需要在每个已启用区域各建一条转发规则 (汇总到 $REGION)。"
  echo "    开启后还能覆盖其它区域的 CloudTrail 停用/删除操作。"
  LOGINS=0
  if confirm "同时通知控制台登录?" n; then LOGINS=1; fi
}

# --------------------------------------------------------------------------- #
# CloudTrail: 有可用的 Trail 就复用, 没有才新建 Trail + S3 桶
# --------------------------------------------------------------------------- #
find_trail() {  # 输出可用 Trail 的 "名称 桶名", 没有则返回 1
  local arn name bucket multi home org global logging
  python3 - "$TMP/trails.json" >"$TMP/trails.txt" <<'PY'
import json, sys
for t in json.load(open(sys.argv[1]))["trailList"]:
    print(t["TrailARN"], t["Name"], t.get("S3BucketName", "-"), t.get("IsMultiRegionTrail", False),
          t.get("HomeRegion", "-"), t.get("IsOrganizationTrail", False), t.get("IncludeGlobalServiceEvents", False))
PY
  while read -r arn name bucket multi home org global; do
    if [[ $global != True ]] || [[ $multi != True && $home != "$REGION" ]]; then
      warn "Trail $name 不覆盖 $REGION 的 IAM 事件, 跳过" >&2; continue
    fi
    if ! logging=$(aws cloudtrail get-trail-status --region "$home" --name "$arn" --query IsLogging --output text 2>/dev/null); then
      warn "Trail $name 无法读取状态 (组织级: $org), 跳过" >&2; continue
    fi
    if [[ $logging != True ]]; then
      warn "Trail $name 已停止记录, 跳过" >&2; continue
    fi
    if ! aws cloudtrail get-event-selectors --region "$home" --trail-name "$arn" --output json >"$TMP/sel.json" 2>/dev/null; then
      warn "Trail $name 正在记录, 但无法读取事件选择器; 假定它记录写入类管理事件" >&2
    elif ! python3 - "$TMP/sel.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
# 两个列表都为空 = 默认设置, 即记录全部管理事件
ok = not (s.get("EventSelectors") or s.get("AdvancedEventSelectors"))
ok = ok or any(x.get("IncludeManagementEvents") and x.get("ReadWriteType") != "ReadOnly" for x in s.get("EventSelectors") or [])
for a in s.get("AdvancedEventSelectors") or []:
    f = {x["Field"]: x for x in a["FieldSelectors"]}
    if "Management" in f.get("eventCategory", {}).get("Equals", []) and "true" not in f.get("readOnly", {}).get("Equals", []):
        ok = True
sys.exit(0 if ok else 1)
PY
    then
      warn "Trail $name 没有记录写入类管理事件, 跳过" >&2; continue
    fi
    echo "$name $bucket"
    return 0
  done <"$TMP/trails.txt"
  return 1
}

ensure_trail() {
  step "检查 CloudTrail"
  local found bucket=$TRAIL-$ACCOUNT-$REGION arn=arn:aws:cloudtrail:$REGION:$ACCOUNT:trail/$TRAIL
  aws cloudtrail describe-trails --include-shadow-trails --output json >"$TMP/trails.json" || die "无法读取 CloudTrail 配置"
  if found=$(find_trail); then
    ok "复用现有 Trail: ${found% *} (S3 桶: ${found#* }), 不新建"
    return
  fi
  warn "没有找到可用的 Trail, EventBridge 收不到 IAM 事件, 需要新建:"
  echo "      Trail  $TRAIL (多区域, 只记录管理事件)"
  echo "      S3 桶  $bucket (日志长期保留, 会产生少量 S3 存储费)"
  echo "      每个区域的第一份管理事件免费; 如果账号里已有其它 Trail, 这份会按量收费。"
  confirm "现在创建?" y || die "已取消。没有正在记录的 Trail, 通知无法工作。"

  if ! exists aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$ACCOUNT"; then
    aws s3api create-bucket --bucket "$bucket" >/dev/null
    ok "已创建 S3 桶 $bucket"
  fi
  aws s3api put-public-access-block --bucket "$bucket" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  cat >"$TMP/bucket.json" <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"AclCheck","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:GetBucketAcl",
  "Resource":"arn:aws:s3:::$bucket","Condition":{"StringEquals":{"aws:SourceArn":"$arn"}}},
 {"Sid":"Write","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject",
  "Resource":"arn:aws:s3:::$bucket/AWSLogs/$ACCOUNT/*",
  "Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control","aws:SourceArn":"$arn"}}}]}
EOF
  aws s3api put-bucket-policy --bucket "$bucket" --policy "file://$TMP/bucket.json"

  if ! exists aws cloudtrail get-trail --name "$arn"; then
    aws cloudtrail create-trail --name "$TRAIL" --s3-bucket-name "$bucket" \
      --is-multi-region-trail --include-global-service-events --enable-log-file-validation >/dev/null
  fi
  aws cloudtrail start-logging --name "$arn"
  ok "Trail $TRAIL 已开启"
}

# --------------------------------------------------------------------------- #
deploy_lambda() {
  step "部署 Lambda"
  DLQ_ARN=arn:aws:sqs:$REGION:$ACCOUNT:$DLQ
  FN_ARN=arn:aws:lambda:$REGION:$ACCOUNT:function:$NAME

  if ! exists aws sqs get-queue-url --queue-name "$DLQ"; then
    aws sqs create-queue --queue-name "$DLQ" \
      --attributes MessageRetentionPeriod=1209600,SqsManagedSseEnabled=true >/dev/null
  fi
  ok "死信队列 $DLQ (发送失败的事件保留 14 天)"

  if ! exists aws iam get-role --role-name "$ROLE"; then
    aws iam create-role --role-name "$ROLE" --assume-role-policy-document \
      '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
    aws iam wait role-exists --role-name "$ROLE"
  fi
  cat >"$TMP/role.json" <<EOF
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["logs:CreateLogStream","logs:PutLogEvents"],"Resource":"arn:aws:logs:$REGION:$ACCOUNT:log-group:$LOG_GROUP:*"},
 {"Effect":"Allow","Action":"sqs:SendMessage","Resource":"$DLQ_ARN"}]}
EOF
  aws iam put-role-policy --role-name "$ROLE" --policy-name "$NAME" --policy-document "file://$TMP/role.json"
  ok "IAM 角色 $ROLE (只能写自己的日志和死信队列)"

  local lg
  lg=$(aws logs describe-log-groups --log-group-name-prefix "$LOG_GROUP" --query "logGroups[?logGroupName=='$LOG_GROUP'].logGroupName" --output text)
  if [[ -z $lg || $lg == None ]]; then
    aws logs create-log-group --log-group-name "$LOG_GROUP"
    aws logs put-retention-policy --log-group-name "$LOG_GROUP" --retention-in-days 90
  fi

  python3 - "$TMP/fn.zip" <<'PY'
import sys, zipfile
info = zipfile.ZipInfo("lambda_function.py")
info.external_attr = 0o644 << 16
info.compress_type = zipfile.ZIP_DEFLATED
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr(info, open("lambda_function.py", encoding="utf-8").read())
PY

  local cfg=(--function-name "$NAME" --runtime python3.12 --handler lambda_function.lambda_handler
    --role "arn:aws:iam::$ACCOUNT:role/$ROLE" --timeout 30 --memory-size 128
    --environment "file://$TMP/env.json" --dead-letter-config "TargetArn=$DLQ_ARN")
  if ((FIRST)); then
    # 新角色需要几秒才能被 Lambda 使用, 失败则重试
    local i err
    for i in {1..12}; do
      if err=$(aws lambda create-function "${cfg[@]}" --zip-file "fileb://$TMP/fn.zip" 2>&1 >/dev/null); then break; fi
      grep -qE 'cannot be assumed|does not have permissions to call' <<<"$err" || die "创建 Lambda 失败: $err"
      ((i < 12)) || die "创建 Lambda 失败: $err"
      echo "    等待 IAM 角色生效..."; sleep 5
    done
    wait_fn
  else
    wait_fn
    aws lambda update-function-code --function-name "$NAME" --zip-file "fileb://$TMP/fn.zip" >/dev/null
    wait_fn
    aws lambda update-function-configuration "${cfg[@]}" >/dev/null
    wait_fn
  fi
  ok "Lambda $NAME"
}

# --------------------------------------------------------------------------- #
put_rule_target() {  # region rule target_json
  local out
  out=$(aws events put-targets --region "$1" --rule "$2" --targets "$3" --query FailedEntryCount --output text)
  [[ $out == 0 ]] || die "规则 $2 ($1) 绑定目标失败"
}

deploy_rules() {
  step "部署 EventBridge 规则"
  local types='"AWS API Call via CloudTrail"' r rule_arn
  local detail='{"eventSource":["iam.amazonaws.com","cloudtrail.amazonaws.com"]}'
  if ((LOGINS)); then
    types+=',"AWS Console Sign In via CloudTrail"'
    # $or 至少要有两个分支, 否则 EventBridge 会把它当成普通字段名, 永远匹配不到
    detail="{\"\$or\":[$detail,{\"eventSource\":[\"signin.amazonaws.com\"],\"eventName\":[\"ConsoleLogin\"]}]}"
  fi
  rule_arn=$(aws events put-rule --name "$RULE" --description "IAM user changes to Lark" --state ENABLED --event-pattern \
    "{\"detail-type\":[$types],\"detail\":$detail}" \
    --query RuleArn --output text)
  # 每次重建授权, 保证指向当前规则
  aws lambda remove-permission --function-name "$NAME" --statement-id eventbridge >/dev/null 2>&1 || true
  aws lambda add-permission --function-name "$NAME" --statement-id eventbridge --action lambda:InvokeFunction \
    --principal events.amazonaws.com --source-arn "$rule_arn" >/dev/null
  put_rule_target "$REGION" "$RULE" "[{\"Id\":\"lambda\",\"Arn\":\"$FN_ARN\"}]"
  ok "规则 $RULE"

  if ((LOGINS)); then
    local bus=arn:aws:events:$REGION:$ACCOUNT:event-bus/default
    if ! exists aws iam get-role --role-name "$FWD_ROLE"; then
      aws iam create-role --role-name "$FWD_ROLE" --assume-role-policy-document \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
      aws iam wait role-exists --role-name "$FWD_ROLE"
      sleep "${ROLE_WAIT:-10}"
    fi
    aws iam put-role-policy --role-name "$FWD_ROLE" --policy-name "$NAME" --policy-document \
      "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"events:PutEvents\",\"Resource\":\"$bus\"}]}"
    enabled_regions >"$TMP/regions.txt"
    while read -r r; do
      aws events put-rule --region "$r" --name "$FWD_RULE" --description "Forward sign-in events to $REGION" --state ENABLED --event-pattern \
        '{"detail-type":["AWS API Call via CloudTrail","AWS Console Sign In via CloudTrail"],"detail":{"$or":[{"eventSource":["cloudtrail.amazonaws.com"]},{"eventSource":["signin.amazonaws.com"],"eventName":["ConsoleLogin"]}]}}' >/dev/null
      put_rule_target "$r" "$FWD_RULE" "[{\"Id\":\"bus\",\"Arn\":\"$bus\",\"RoleArn\":\"arn:aws:iam::$ACCOUNT:role/$FWD_ROLE\"}]"
    done <"$TMP/regions.txt"
    ok "转发规则 $FWD_RULE ($(wc -l <"$TMP/regions.txt") 个区域)"
  elif exists aws iam get-role --role-name "$FWD_ROLE"; then
    remove_forwarding
    ok "已移除之前的登录转发规则"
  fi
}

# --------------------------------------------------------------------------- #
send_test() {
  step "发送测试卡片"
  python3 - "$ACCOUNT" >"$TMP/event.json" <<'PY'
import json, sys, time
acct = sys.argv[1]
print(json.dumps({"account": acct, "region": "us-east-1", "detail": {
    "eventID": "00000000-0000-0000-0000-000000000000", "eventName": "TagUser",
    "eventSource": "iam.amazonaws.com", "awsRegion": "us-east-1", "readOnly": False,
    "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "sourceIPAddress": "192.0.2.1", "userAgent": "deploy.sh test",
    "userIdentity": {"type": "IAMUser", "userName": "TEST-MESSAGE", "accountId": acct},
    "requestParameters": {"userName": "TEST-MESSAGE", "note": "deploy.sh test, no real change was made"}}}))
PY
  local err
  err=$(aws lambda invoke --function-name "$NAME" --payload "fileb://$TMP/event.json" \
    --query FunctionError --output text "$TMP/out.json") || die "调用 Lambda 失败"
  if [[ $err == None ]] && grep -q '"sent"' "$TMP/out.json"; then
    ok "Lark 已接收, 请到群里确认能看到操作人为 TEST-MESSAGE 的卡片"
  elif [[ $err == None ]]; then
    warn "Lambda 正常, 但测试事件没有发送 (被你的过滤规则跳过?): $(cat "$TMP/out.json")"
  else
    cat "$TMP/out.json"; echo
    die "AWS 资源已部署, 但 Lark 没有接收消息。
  常见原因: Webhook 填错 / 开了签名校验但没填密钥 / 机器人设置了关键词 (把关键词设为 AWS) 或 IP 白名单。
  修正后重新运行: bash deploy.sh"
  fi
}

# --------------------------------------------------------------------------- #
remove_rule() {  # region rule target_id
  if exists aws events describe-rule --region "$1" --name "$2"; then
    aws events remove-targets --region "$1" --rule "$2" --ids "$3" >/dev/null
    aws events delete-rule --region "$1" --name "$2"
  fi
}

remove_role() {
  if exists aws iam get-role --role-name "$1"; then
    aws iam delete-role-policy --role-name "$1" --policy-name "$NAME" 2>/dev/null || true
    aws iam delete-role --role-name "$1"
  fi
}

remove_forwarding() {
  local r
  enabled_regions >"$TMP/regions.txt"
  while read -r r; do remove_rule "$r" "$FWD_RULE" bus; done <"$TMP/regions.txt"
  remove_role "$FWD_ROLE"
}

uninstall() {
  step "卸载"
  echo "    将删除: Lambda、EventBridge 规则、IAM 角色、死信队列 (含其中未处理的事件)、Lambda 日志"
  echo "    不会删除: CloudTrail Trail 和日志 S3 桶"
  confirm "确认卸载?" n || die "已取消"
  if exists aws iam get-role --role-name "$FWD_ROLE"; then remove_forwarding; fi
  remove_rule "$REGION" "$RULE" lambda
  if exists aws lambda get-function --function-name "$NAME"; then aws lambda delete-function --function-name "$NAME" >/dev/null; fi
  if exists aws sqs get-queue-url --queue-name "$DLQ"; then
    aws sqs delete-queue --queue-url "$(aws sqs get-queue-url --queue-name "$DLQ" --query QueueUrl --output text)"
  fi
  remove_role "$ROLE"
  aws logs delete-log-group --log-group-name "$LOG_GROUP" 2>/dev/null || true
  ok "已卸载。如不再需要审计日志, 请自行在控制台删除 Trail $TRAIL 和它的 S3 桶。"
}

# --------------------------------------------------------------------------- #
case ${1:-deploy} in
  deploy)
    preflight
    confirm "部署到这个账号?" y || die "已取消"
    collect_config; ensure_trail; deploy_lambda; deploy_rules; send_test
    step "部署完成"
    echo "    实际验证: 在 IAM 控制台新建一个测试用户, 通常几分钟内群里会收到 CreateUser 通知。"
    echo "    调整过滤规则: Lambda 控制台 -> $NAME -> 配置 -> 环境变量"
    ;;
  test) preflight; send_test ;;
  uninstall) preflight; uninstall ;;
  *) die "用法: bash deploy.sh [deploy|test|uninstall]" ;;
esac
