# ads-block

sing-box 广告拦截远程规则集，每日自动构建，rule-set 二进制版本 2，兼容 sing-box 1.11 及以上。

## 使用

```json
{
  "type": "remote",
  "tag": "singbox-adblock",
  "format": "binary",
  "url": "https://cdn.jsdelivr.net/gh/tikw-1130/ads-block@rule-set/{tag}.srs",
  "download_detour": "direct"
}
```

路由中拦截：

```json
{ "rule_set": ["singbox-adblock"], "action": "reject" }
```

## 开源

本仓库代码开源，规则数据来自各上游开源过滤列表（AWAvenue、OISD、anti-AD、AdGuard、EasyList、HaGeZi、StevenBlack、AdRules 等），版权归各上游项目所有。
