# Telegram 入群验证（Cloudflare Workers 双 Worker）

新成员入群即禁言，群内仅本人可见的 ephemeral 消息给出两条验证路径，
任一通过 Turnstile 后自动解禁：

1. **群内按钮（主路径）**：Direct Link / Main Mini App，服务端验签
   Telegram `initData` 确认账号 == 被禁言账号，直达 Turnstile。
2. **外部浏览器备用链接**：Telegram OIDC 登录（Authorization Code + PKCE），
   回调验 `id_token` 确认账号一致，再过 Turnstile。

## 架构

- `worker-a`：webhook 端。新成员入群 → `restrictChatMember` 禁言 →
  签发 Mini App compact token（58 字符）与备用链接 token →
  ephemeral 消息（按钮 + 备用链接）。非白名单群自动退群。
- `worker-b`：解禁端。`/miniapp`、`/api/miniapp/session`（initData 验签）、
  `/v`（备用链接登录页）、`/auth/callback`（OIDC 回调）、
  `/api/verify`（Turnstile siteverify + 解禁）。
- 无状态：无 KV/D1，token 均为 HMAC-SHA256 自包含签名，两 Worker 共用
  `SIGNING_SECRET`。

## 部署

见 [DEPLOY.md](./DEPLOY.md)。要点：BotFather 启用 Main Mini App 并登记
`https://<worker-b 域名>/miniapp`；OIDC 需登记 Trusted Origins 与
Redirect URI `https://<worker-b 域名>/auth/callback` 并取得 Client
ID/Secret（签名算法保持 RS256）；为 worker-b 域名建 Turnstile widget；
先把群 ID 写入两边 `WHITELIST_CHAT_IDS` 部署，再拉 bot 入群给管理员
（封禁/限制用户权限）。

## 注意

- OIDC 确认投递依赖手机 App（OAUTH_REQUEST push / deep link），
  Desktop/Web 可能收不到确认；Mini App 路径不依赖 OIDC。
- 机密（BOT_TOKEN / SIGNING_SECRET / TG_CLIENT_SECRET /
  TURNSTILE_SECRET_KEY / WEBHOOK_SECRET_TOKEN）只走 Worker secrets，
  不进代码与配置。
