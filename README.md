# myProject

## 软件包证书检查工具 (check_certs.py)

扫描研发阶段的软件包/目录，检测其中是否包含证书或密钥文件。

### 检测能力

| 检测方式 | 说明 |
|---------|------|
| 标准后缀 | `.pem`, `.crt`, `.cer`, `.key`, `.p12`, `.pfx`, `.jks` 等 30+ 种后缀 |
| PEM 头部 | `-----BEGIN CERTIFICATE-----`, `-----BEGIN PRIVATE KEY-----` 等 |
| 文件魔数 | DER/ASN.1, JKS (`0xFEEDFEED`), JCEKS (`0xCECECECE`) |
| 非标准后缀 | 内容扫描 `.txt`, `.dat`, `.bin`, `.bak`, `.conf` 等文件中的证书 |
| Base64 编码 | 整个文件为 Base64 编码的证书 |
| Hex 编码 | 整个文件为十六进制编码的证书 |
| URL 编码 | `%2D%2D%2D%2DBEGIN...` 形式的证书 |
| 嵌入式检测 | 代码/配置文件中硬编码的证书 (`.py`, `.js`, `.yaml`, `.json`, `.env` 等) |
| SSH 密钥 | `ssh-rsa`, `ssh-ed25519` 等公钥格式 |

### 支持的包格式

ZIP, JAR, WAR, APK, WHL, TAR, TAR.GZ, TGZ, TAR.BZ2, TAR.XZ 等。

### 使用方法

```bash
# 扫描目录
python3 check_certs.py ./my-project

# 扫描压缩包
python3 check_certs.py app-1.0.jar
python3 check_certs.py release.tar.gz

# JSON 格式输出（方便CI/CD集成）
python3 check_certs.py ./dist --json

# 详细模式
python3 check_certs.py package.zip -v
```

### CI/CD 集成

脚本在发现高风险项时返回退出码 `1`，可直接集成到 CI 流水线：

```yaml
# GitLab CI 示例
cert-check:
  script:
    - python3 check_certs.py ./build-output
  allow_failure: false
```

### 风险等级

- **高**: 私钥文件、PKCS#12 证书库、编码后的证书/密钥
- **中**: X.509 证书、代码中嵌入的证书
- **低**: 公钥文件

### 依赖

仅使用 Python 3 标准库，无需安装额外依赖。