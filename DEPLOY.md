# 部署步骤

1. BotFather 建 bot，记下 BOT_TOKEN；在 bot 设置里启用 Main Mini App，
   URL 填 `https://<worker-b 域名>/miniapp`；切 OIDC 登录，登记
   Trusted Origin `https://<worker-b 域名>` 与 Redirect URI
   `https://<worker-b 域名>/auth/callback`，取得 Client ID/Secret，
   签名算法保持 RS256。
2. Cloudflare 建 Turnstile widget，域名填 worker-b 域名，记 Site Key/Secret。
3. 改两边 `cloudflare.config.ts` 公开变量：`WHITELIST_CHAT_IDS`（群 ID，
   逗号分隔）、`WORKER_B_URL`、`TG_CLIENT_ID`、`TURNSTILE_SITE_KEY`、
   `BOT_USERNAME`、`MINIAPP_SHORT_NAME`（空 = Main Mini App）。
4. 生成随机 `SIGNING_SECRET` 与 `WEBHOOK_SECRET_TOKEN`，用
   `cf deploy --secrets-file` 或 secrets 命令设置两边机密后部署：
   worker-a 需 BOT_TOKEN/SIGNING_SECRET/WEBHOOK_SECRET_TOKEN；
   worker-b 需 BOT_TOKEN/SIGNING_SECRET/TG_CLIENT_SECRET/TURNSTILE_SECRET_KEY。
5. 设置 webhook 指向 worker-a，`allowed_updates=["message","my_chat_member"]`，
   `secret_token` 与 WEBHOOK_SECRET_TOKEN 一致。
6. 白名单部署生效后再拉 bot 入群，给管理员权限（必须含封禁/限制用户）。
   顺序不能反，否则 bot 会自动退群。
7. 小号端到端测试：入群禁言 → 群内按钮 Mini App 验证解禁；
   退群重进 → 外部浏览器备用链接 OIDC 验证解禁。
