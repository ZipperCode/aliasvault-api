# AliasVault CLI

一个最小 `Python`（脚本）工具，用真实 AliasVault 服务端实现：

- 登录并保存 `accessToken`（访问令牌）/`refreshToken`（刷新令牌）
- 自动刷新令牌，失败后回退到账号密码重新登录
- 创建和删除邮箱别名
- 按邮箱列出邮件
- 按邮件 `id`（标识）读取和删除邮件

## 安装

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## 用法

```bash
python main.py login --username you@example.com --password 'secret'
python main.py whoami
python main.py alias-create --email-prefix demo
python main.py alias-delete --email demo@example.com
python main.py mail-list --email demo@example.com
python main.py mail-get --id 123
python main.py mail-delete --id 123
```

会话默认保存在 `vault_data/session.json`（会话文件）。

当前限制：

- 还不支持 `2FA`（双因素认证）
- 第一版只覆盖私有域名主链
- 服务端地址已写死为 `https://app.aliasvault.net/api`
