# IAM 用户变更 → Lark 通知

CloudTrail → EventBridge → Lambda → Lark 群机器人。

## 一键部署

用有管理员权限的身份打开 AWS CloudShell，执行：

```bash
git clone https://github.com/userreksai/AWS-lambdaiam-user-lark.git
cd AWS-lambdaiam-user-lark && bash deploy.sh
```

脚本会提示输入 Lark Webhook 地址（不会写进代码仓库，只保存在 Lambda 环境变量里），最后向群里发一条测试卡片。

| 命令 | 作用 |
|---|---|
| `bash deploy.sh` | 部署或更新，可重复执行，会保留已改过的过滤规则 |
| `bash deploy.sh test` | 只发送测试卡片 |
| `bash deploy.sh uninstall` | 卸载，保留 Trail 和日志 S3 桶 |

## 会创建什么

全部在 `us-east-1`，因为 IAM 事件只投递到这个区域。

- **CloudTrail Trail 和 S3 桶**：账号里已有可用的 Trail（包括组织级）就直接复用，没有才新建。
- **Lambda** `iam-user-change-lark`、它的 IAM 角色和日志组（保留 90 天）。
- **SQS 死信队列** `iam-user-change-lark-dlq`：发送失败的事件保留 14 天。
- **EventBridge 规则** `iam-user-change-lark`：匹配 IAM 和 CloudTrail 的写操作。
- **登录转发规则（可选）**：控制台登录事件分散在多个区域，选择开启后会在每个已启用区域建一条规则，汇总到 `us-east-1`。

## 谁的操作会通知

默认只通知 **IAM 用户和根账号**的操作。通过角色（包括 SSO）做的变更默认不通知，可以在 Lambda 环境变量里调整：

| 环境变量 | 说明 |
|---|---|
| `ALLOW_ROLE_PATTERNS` | 额外通知的角色，例如 `awsreservedsso_*`（SSO 用户） |
| `ALLOWED_IDENTITY_TYPES` | 身份类型白名单，`*` 表示不限制 |
| `IGNORE_PRINCIPALS` | 忽略的用户或角色，例如 `terraform*,ci-*` |
| `IGNORE_EVENT_NAMES` | 忽略的事件，例如 `ChangePassword` |
| `ONLY_HIGH_RISK` | `true` 表示只通知高危操作 |
| `MENTION_ALL_ON_HIGH_RISK` | `true` 表示高危操作 @所有人 |

其余变量见 `lambda_function.py` 开头的 `CONFIG`。

## 收不到通知时

1. 运行 `bash deploy.sh test`。测试卡片收不到，说明是 Lark 一侧的问题：检查 Webhook、签名密钥、关键词（可设为 `AWS`）和 IP 白名单。
2. 测试卡片正常但真实操作没有通知，看 CloudWatch 日志组 `/aws/lambda/iam-user-change-lark`，`SKIP` 行会写明跳过原因。

## 与 AWS-lambdaiam-user 的关系

[AWS-lambdaiam-user](https://github.com/userreksai/AWS-lambdaiam-user) 监控香港和新加坡区域，不包含 IAM 用户变更；本仓库补上这部分。两套资源的区域和名称都不同，可以在同一账号并存。它的 Trail 是单区域的，收不到 IAM 事件，所以本脚本不会复用它，而是另建一条多区域 Trail；香港和新加坡的管理事件因此会有第二份，按 CloudTrail 价格收费。
