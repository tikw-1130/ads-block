# sing-box-adblock

sing-box 广告拦截远程规则集，每日自动构建。两个版本：

| tag | 说明 |
|---|---|
| `sing-box-adblock` | 完整版：高权重源单源入集，其余域名需 2 个独立源收录 |
| `sing-box-adblock-lite` | 精简版：高权重源单源入集，其余域名需 3 个独立源收录，体积与误杀更低 |

## 使用

```json
{
  "type": "remote",
  "tag": "sing-box-adblock",
  "format": "binary",
  "url": "https://cdn.jsdelivr.net/gh/tikw-1130/ads-bolock@rule-set/{tag}.srs",
  "download_detour": "direct"
}
```

`{tag}` 换成 `sing-box-adblock` 或 `sing-box-adblock-lite`。rule-set 二进制版本为 2，兼容 sing-box 1.11 及以上。

路由中拦截示例：

```json
{ "rule_set": ["sing-box-adblock"], "action": "reject" }
```

## 构建方法

多源分级投票入集，避免单一聚合源的噪音直接进入拦截集：

- 高权重（单源入集）：AWAvenue 秋风广告规则、OISD small —— 人工维护、误杀低
- 投票源：anti-AD、AdGuard 中文/移动/DNS、EasyList China、HaGeZi Pro mini、EasyList、EasyPrivacy、StevenBlack hosts、AdRules DNS
- 解析保粒度：`||domain^` 转 `domain_suffix`，hosts 精确条目保持 `domain` 不泛化；带路径或范围修饰符的规则丢弃，不提取域名硬拦
- 上游 `@@` 放行例外做差集；本地误杀放行名单见 `allowlist.txt`，加一行下次构建生效

GitHub Actions 每日 09:00（Asia/Shanghai）构建，产物发布到 `rule-set` 分支（单 commit 强推）。任一源下载或解析失败则整次构建失败，保留上一版。

## 本地构建

```bash
go run ./cmd/build-adblock
# 产物在 dist/rule-set/
```
