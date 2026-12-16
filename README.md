# 绿翼京师会员管理系统

独立部署：Vercel + Supabase。前端静态文件位于 `public/`，API 位于 `api/`。

在 Vercel 项目设置中添加服务端环境变量 `SUPABASE_SECRET_KEY`（不要使用 NEXT_PUBLIC 前缀，不要提交到 Git）。

数据库继续使用既有 Supabase 项目及 `sql-bridge` Edge Function。

页脚提示：组织内部网站，请不要外传。
