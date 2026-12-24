# ads-block

基于上游广告过滤列表自动生成 `sing-box` 远程 rule-set 文件。
下载地址：
- `adblock`：https://github.com/tikw-1130/ads-block/tree/rule-set

## sing-box 远程 rule-set 示例

```json
{
  "route": {
    "rule_set": [
      {
        "tag": "singbox-adblock",
        "type": "remote",
        "format": "binary",
        "url": "https://cdn.jsdelivr.net/gh/tikw-1130/ads-block@rule-set/singbox-adblock.srs"
      }
    ]
  }
}
```

## 许可提醒

本仓库生成的规则文件基于上游公开数据重新整理并分发，使用前请自行确认上游项目的许可证、免责声明和再分发要求。
