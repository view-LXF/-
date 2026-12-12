# OSINT 公开溯源与 Mobile 移动端静态分析速查

## 1. OSINT 地理与公开信息溯源检查表

### 1.1 图片与文档元信息提取（第一步必跑）
```bash
# 使用本套件工具箱提取魔数/熵/内嵌签名
python "$CTF_TOOLKIT/ctf_cli.py" file ./photo.jpg
# 提取完整 EXIF / XMP / IPTC（含 GPS、相机型号、修改软件、缩略图）
exiftool -a -u -g1 ./photo.jpg
```
- **GPS 坐标转换**：度分秒转十进制度 `deg + min/60 + sec/3600`（南纬 S 与西经 W 取负）。
- **无 EXIF 时的视觉线索拆解顺序**：
  1. **文字与语言**：店铺招牌、街名、电话区号、域名后缀（`.jp`/`.de`/`.uk`）、货币符号。
  2. **交通制式**：靠左/靠右行驶、车牌颜色与版式、红绿灯样式、道路标线颜色（黄线 vs 白线）。
  3. **基础设施**：电线杆材质与横担形状、消防栓颜色、邮筒样式、井盖花纹、屋顶瓦片与植被气候带。
  4. **时间与方位**：根据阴影长度与方向估算太阳方位角，结合时钟/日照反推经纬度或拍摄时段。

### 1.2 域名、证书与代码仓库公开溯源
```bash
# 查询历史 DNS 记录与 TXT/SPF/DMARC 线索
dig +short example.com ANY
dig +short example.com TXT

# 查询证书透明度日志（crt.sh）枚举历史子域名
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sort -u

# 检查 Git 仓库历史提交中的作者邮箱与已删除文件
git log --all --stat
git log --all --format="%H %an <%ae> %ad %s"
```

---

## 2. Mobile 移动端常见架构快速解包与分析

### 2.1 Android APK 标准静态流水线
```bash
# 1. 解压查看原始资源、证书与原生库
unzip -q app.apk -d ./work/apk_raw
ls ./work/apk_raw/lib/ ./work/apk_raw/assets/

# 2. 反编译资源与 smali / Java 源码
apktool d app.apk -o ./work/apk_smali
jadx -d ./work/apk_java app.apk

# 3. 快速定位入口 Activity、硬编码 URL/密钥与 Native 方法
grep -rnE "System\.loadLibrary|native |http://|https://|flag|secret|AES|SecretKeySpec" ./work/apk_java/sources
```
- 发现 `lib/<arch>/lib*.so` 且 Java 层声明了 `native` 方法时，先跑 `ctf_cli.py elf` 看架构与保护，再交 `ctf-reverse`（IDA/Ghidra MCP）分析 `JNI_OnLoad` 与 `Java_<pkg>_<cls>_<method>`。

### 2.2 Flutter 应用逆向（`libapp.so`）
- 识别特征：`lib/arm64-v8a/` 中同时存在 `libflutter.so` 与 `libapp.so`。
- 分析要点：Dart AOT 编译逻辑不在 `classes.dex` 中，需使用 `blutter`（`python3 blutter.py ./work/apk_raw/lib/arm64-v8a ./work/blutter_out`）还原 `objs.txt`（Dart 对象池字符串）与带符号的 `asm/` 目录，优先在 `objs.txt` 搜索路由、密钥与报错提示。

### 2.3 UniApp / Electron / Hybrid 混合应用
- **UniApp / Cordova**：重点检查 `assets/apps/__UNI__*/www/` 或 `assets/www/` 下的 `app-service.js`、`manifest.json`、`.map` SourceMap 文件。
- **Electron**：检查 `resources/app.asar`，使用 `npx @electron/asar extract app.asar ./work/asar_out` 解包后直接审计前端 JS 与预加载脚本。

### 2.4 微信小程序包（`.wxapkg`）
- 识别魔数：首字节 `0xBE`，随后大端 4 字节版本与索引长度，索引结束标志 `0xED`。
- 解包后重点查阅 `app-config.json`（完整页面路由与 Tab 配置）、`app-service.js`（核心业务逻辑、API 基址、前端加解密函数）与各分包目录。
