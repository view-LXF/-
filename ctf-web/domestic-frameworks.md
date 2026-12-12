# 国内赛事常见 Web 技术栈 — 架构识别与源码审计检查清单

在国内 CTF（如强网杯、CISCN、DASCTF、省赛/国赛）中，PHP 与 Java 框架题极为高频。**审计铁律：先核对依赖版本与框架配置，再对照官方原版做源码 Diff（可协同 `ctf-anti-ai-trap`），优先定位自定义路由、中间件与输入校验分支。**

---

## 1. PHP 生态常见架构与审计切入点

### 1.1 现代常驻内存与主流框架识别
- **ThinkPHP（5.x / 6.x / 8.x）**：
  - 入口与配置：`public/index.php`、`composer.json`、`config/app.php`、`route/`。
  - 审计关注点：路由分发模式（是否关闭强制路由）、模板视图渲染路径校验、上传目录配置、以及自定义模型与序列化入口。
- **Webman / Workerman（常驻内存 PHP 框架）**：
  - 入口与配置：`start.php`、`config/route.php`、`config/middleware.php`、`composer.json`（查看 `monolog`、`guzzle`、`symfony` 等依赖版本）。
  - 审计关注点：常驻进程下的全局/静态变量状态污染、会话存储后端配置、中间件鉴权路径匹配边界（如大小写、斜杠规范化）。

### 1.2 PHP 内置标准库类（SPL / 原生类）源码审计清单
当题目存在对象反序列化或动态实例化（`new $class($arg)`）但缺少业务自定义类时，审计可重点关注 PHP 标准内置类的构造函数与魔术方法行为：
- **目录与文件读取类**：`DirectoryIterator`、`FilesystemIterator`、`GlobIterator`、`SplFileObject`（只读遍历或逐行读取文件）。
- **XML / 网络客户端类**：`SimpleXMLElement`（注意 libxml 外部实体配置开关）、`SoapClient`（注意内置 HTTP 客户端头部构造与目标地址白名单校验）。
- **异常与回显类**：`Error`、`Exception`（`__toString` 序列化输出时的编码与转义检查）。

---

## 2. Java 生态常见框架与配置审计切入点

拿到 Java Web 题目（`.jar` / `.war` / Maven 项目）后，**第一步先读 `pom.xml` 或解压 `BOOT-INF/lib/` 列出全部依赖版本**，不要盲猜：

| 常见组件/框架 | 配置文件与入口位置 | 源码审计与安全加固检查项 |
| :--- | :--- | :--- |
| **Spring Boot / Spring MVC** | `application.yml` / `application.properties`、`@RequestMapping` / `Interceptor` | 检查 Actuator 端点暴露配置、鉴权拦截器路径匹配规则（尾部 `/`、`;` 矩阵参数、后缀匹配差异）、SpEL 表达式是否接触外部输入 |
| **JSON 解析库（Fastjson / Jackson / Gson）** | `pom.xml` + `JSON.parse*` / `ObjectMapper` 调用点 | 核对版本与 `safeMode` / `AutoType` / `enableDefaultTyping` 开关状态 |
| **安全认证框架（Apache Shiro / Spring Security）** | `ShiroConfig.java`、`SecurityConfig.java` | 检查 RememberMe 密钥是否硬编码、URL 路径匹配器与后端 Controller 解析是否一致 |
| **模板引擎（Thymeleaf / FreeMarker / Velocity）** | 视图返回名 `return "page/" + userInput` | 核对视图名称是否允许用户拼接片段表达式或路径穿越 |
| **配置中心 / 日志与 RPC 组件（Nacos / Log4j2 / Hessian / Dubbo）** | `pom.xml`、启动参数与接口鉴权 Filter | 核对依赖版本、默认身份开关、反序列化类白名单与出网隔离策略 |

---

## 3. 通用排查流程
1. **依赖盘点**：`composer.json` / `composer.lock` / `pom.xml` / `package.json` 优先定位第三方组件与精确版本。
2. **源码 Diff**：将题目关键控制器/中间件与官方模板对比，1 分钟锁定出题人刻意引入的逻辑缺陷或过滤规则。
3. **验证闭环**：在本地或测试容器复现行为差异，确认边界条件后再整理复盘。
