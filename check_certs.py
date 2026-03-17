#!/usr/bin/env python3
"""
软件包证书检查工具

扫描指定目录/压缩包，检测其中是否包含证书文件，包括：
1. 标准后缀的证书文件 (.pem, .crt, .cer, .der, .key, .p12, .pfx, .jks 等)
2. 非标准后缀但内容是证书的文件（通过内容特征识别）
3. 经过编码的证书（Base64、Hex、URL编码等）
4. 嵌入在其他文件中的证书内容

用法:
    python3 check_certs.py <目标路径>       # 扫描目录
    python3 check_certs.py <包文件>          # 扫描压缩包 (zip/tar/tar.gz/tgz/jar/war/apk/whl)
    python3 check_certs.py <目标路径> --json # JSON格式输出
"""

import argparse
import base64
import binascii
import io
import os
import re
import struct
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import BinaryIO, Optional
from urllib.parse import unquote_to_bytes


# ─── 常量定义 ──────────────────────────────────────────────────────────────────

class CertType(Enum):
    """证书/密钥类型"""
    X509_CERT = "X.509 证书"
    PRIVATE_KEY = "私钥"
    PUBLIC_KEY = "公钥"
    PKCS12 = "PKCS#12 证书库"
    JKS = "Java KeyStore"
    JCEKS = "Java JCEKS KeyStore"
    CRL = "证书吊销列表"
    CSR = "证书签名请求"
    SSH_KEY = "SSH 密钥"
    PGP_KEY = "PGP 密钥"
    DER_ENCODED = "DER 编码证书"
    PKCS7 = "PKCS#7 签名"


class DetectMethod(Enum):
    """检测方式"""
    BY_EXTENSION = "文件后缀匹配"
    BY_PEM_HEADER = "PEM 头部标识"
    BY_MAGIC_BYTES = "文件魔数匹配"
    BY_CONTENT_PATTERN = "内容特征匹配"
    BY_BASE64_DECODE = "Base64 解码后检测"
    BY_HEX_DECODE = "Hex 解码后检测"
    BY_URL_DECODE = "URL 解码后检测"
    BY_EMBEDDED = "嵌入式证书检测"


# 标准证书文件后缀
CERT_EXTENSIONS = {
    # X.509 证书
    ".pem", ".crt", ".cer", ".cert", ".ca-bundle",
    # DER 编码
    ".der", ".asn1",
    # 私钥
    ".key", ".priv", ".privkey", ".private",
    # PKCS#12
    ".p12", ".pfx",
    # PKCS#7
    ".p7b", ".p7c", ".p7s",
    # Java KeyStore
    ".jks", ".keystore", ".truststore", ".jceks", ".bks", ".uber",
    # 证书请求
    ".csr", ".req",
    # 证书吊销列表
    ".crl",
    # SSH 密钥
    ".pub",
    # PGP
    ".asc", ".gpg", ".pgp",
    # 其他
    ".ks", ".ts", ".pki",
}

# 非标准但可疑的后缀（需要进一步内容检测确认）
SUSPICIOUS_EXTENSIONS = {
    ".txt", ".dat", ".bin", ".bak", ".old", ".orig", ".backup",
    ".conf", ".cfg", ".config", ".ini", ".properties",
    ".enc", ".encoded", ".b64", ".base64", ".hex",
    ".ssl", ".tls", ".ca", ".chain", ".bundle", ".credential",
    ".secret", ".secrets", ".credentials",
}

# PEM 头部标识模式
PEM_HEADERS = [
    (rb"-----BEGIN CERTIFICATE-----", CertType.X509_CERT),
    (rb"-----BEGIN X509 CERTIFICATE-----", CertType.X509_CERT),
    (rb"-----BEGIN TRUSTED CERTIFICATE-----", CertType.X509_CERT),
    (rb"-----BEGIN RSA PRIVATE KEY-----", CertType.PRIVATE_KEY),
    (rb"-----BEGIN DSA PRIVATE KEY-----", CertType.PRIVATE_KEY),
    (rb"-----BEGIN EC PRIVATE KEY-----", CertType.PRIVATE_KEY),
    (rb"-----BEGIN PRIVATE KEY-----", CertType.PRIVATE_KEY),
    (rb"-----BEGIN ENCRYPTED PRIVATE KEY-----", CertType.PRIVATE_KEY),
    (rb"-----BEGIN OPENSSH PRIVATE KEY-----", CertType.SSH_KEY),
    (rb"-----BEGIN RSA PUBLIC KEY-----", CertType.PUBLIC_KEY),
    (rb"-----BEGIN PUBLIC KEY-----", CertType.PUBLIC_KEY),
    (rb"-----BEGIN CERTIFICATE REQUEST-----", CertType.CSR),
    (rb"-----BEGIN NEW CERTIFICATE REQUEST-----", CertType.CSR),
    (rb"-----BEGIN X509 CRL-----", CertType.CRL),
    (rb"-----BEGIN CRL-----", CertType.CRL),
    (rb"-----BEGIN PKCS7-----", CertType.PKCS7),
    (rb"-----BEGIN CMS-----", CertType.PKCS7),
    (rb"-----BEGIN PGP PUBLIC KEY BLOCK-----", CertType.PGP_KEY),
    (rb"-----BEGIN PGP PRIVATE KEY BLOCK-----", CertType.PGP_KEY),
    (rb"-----BEGIN SSH2 PUBLIC KEY-----", CertType.SSH_KEY),
]

# 文件魔数(Magic Bytes)
MAGIC_BYTES = [
    # PKCS#12 / PFX
    (b"\x30\x82", 0, CertType.PKCS12, "ASN.1 SEQUENCE (可能为DER/PKCS12)"),
    # Java KeyStore
    (b"\xfe\xed\xfe\xed", 0, CertType.JKS, "Java KeyStore (JKS)"),
    # JCEKS
    (b"\xce\xce\xce\xce", 0, CertType.JCEKS, "Java JCEKS KeyStore"),
]

# SSH 公钥前缀
SSH_KEY_PREFIXES = [
    b"ssh-rsa ", b"ssh-dss ", b"ssh-ed25519 ",
    b"ecdsa-sha2-nistp256 ", b"ecdsa-sha2-nistp384 ", b"ecdsa-sha2-nistp521 ",
    b"sk-ssh-ed25519@openssh.com ", b"sk-ecdsa-sha2-nistp256@openssh.com ",
]

# 支持的压缩包格式
ARCHIVE_EXTENSIONS = {
    ".zip", ".jar", ".war", ".ear", ".apk", ".whl", ".egg", ".aar",
    ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz",
    ".gz", ".bz2", ".xz",
    ".rpm", ".deb", ".nupkg",
}


# ─── 数据结构 ──────────────────────────────────────────────────────────────────

@dataclass
class CertFinding:
    """一条证书检测结果"""
    file_path: str
    cert_type: CertType
    detect_method: DetectMethod
    detail: str = ""
    risk_level: str = "高"  # 高/中/低
    file_size: int = 0
    offset: int = -1  # 在文件中的偏移量，-1表示整个文件

    def to_dict(self):
        return {
            "file_path": self.file_path,
            "cert_type": self.cert_type.value,
            "detect_method": self.detect_method.value,
            "detail": self.detail,
            "risk_level": self.risk_level,
            "file_size": self.file_size,
        }


@dataclass
class ScanResult:
    """扫描结果汇总"""
    target: str
    total_files: int = 0
    scanned_files: int = 0
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def to_dict(self):
        return {
            "target": self.target,
            "total_files": self.total_files,
            "scanned_files": self.scanned_files,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


# ─── 核心检测引擎 ──────────────────────────────────────────────────────────────

class CertChecker:
    """证书检测引擎"""

    # 扫描的最大文件大小 (50MB)
    MAX_FILE_SIZE = 50 * 1024 * 1024
    # 用于内容检测的读取大小 (前 8KB 足以检测大部分特征)
    PEEK_SIZE = 8192

    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    def scan(self, target_path: str) -> ScanResult:
        """扫描目标路径（目录或压缩包）"""
        target = Path(target_path).resolve()
        result = ScanResult(target=str(target))

        if not target.exists():
            result.errors.append(f"路径不存在: {target}")
            return result

        if target.is_file() and self._is_archive(target):
            self._scan_archive(target, result)
        elif target.is_dir():
            self._scan_directory(target, result)
        elif target.is_file():
            result.total_files = 1
            result.scanned_files = 1
            self._check_file(target, str(target), result)
        else:
            result.errors.append(f"不支持的目标类型: {target}")

        return result

    def _is_archive(self, path: Path) -> bool:
        """判断是否为支持的压缩包"""
        name_lower = path.name.lower()
        for ext in ARCHIVE_EXTENSIONS:
            if name_lower.endswith(ext):
                return True
        return False

    # ── 目录扫描 ──

    def _scan_directory(self, dir_path: Path, result: ScanResult):
        """递归扫描目录"""
        for root, dirs, files in os.walk(dir_path):
            # 跳过常见的版本控制和依赖目录
            dirs[:] = [d for d in dirs if d not in {".git", ".svn", "__pycache__", "node_modules"}]
            for fname in files:
                fpath = Path(root) / fname
                result.total_files += 1
                try:
                    # 跳过过大的文件
                    if fpath.stat().st_size > self.MAX_FILE_SIZE:
                        continue
                    # 如果是嵌套的压缩包，递归处理
                    if self._is_archive(fpath):
                        self._scan_archive(fpath, result)
                    else:
                        result.scanned_files += 1
                        self._check_file(fpath, str(fpath.relative_to(dir_path)), result)
                except (PermissionError, OSError) as e:
                    result.errors.append(f"无法读取 {fpath}: {e}")

    # ── 压缩包扫描 ──

    def _scan_archive(self, archive_path: Path, result: ScanResult):
        """扫描压缩包内的文件"""
        name_lower = archive_path.name.lower()
        prefix = f"[{archive_path.name}]/"

        try:
            if name_lower.endswith((".zip", ".jar", ".war", ".ear", ".apk",
                                     ".whl", ".egg", ".aar", ".nupkg")):
                self._scan_zip(archive_path, prefix, result)
            elif name_lower.endswith((".tar", ".tar.gz", ".tgz",
                                       ".tar.bz2", ".tar.xz")):
                self._scan_tar(archive_path, prefix, result)
            else:
                # 尝试作为 zip 打开
                if zipfile.is_zipfile(str(archive_path)):
                    self._scan_zip(archive_path, prefix, result)
        except Exception as e:
            result.errors.append(f"无法解析压缩包 {archive_path}: {e}")

    def _scan_zip(self, zip_path: Path, prefix: str, result: ScanResult):
        """扫描 ZIP 格式压缩包"""
        with zipfile.ZipFile(str(zip_path), "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                result.total_files += 1
                if info.file_size > self.MAX_FILE_SIZE:
                    continue
                result.scanned_files += 1
                try:
                    data = zf.read(info.filename)
                    display_path = prefix + info.filename
                    self._check_data(data, display_path, result)
                except Exception as e:
                    result.errors.append(f"无法读取 {prefix}{info.filename}: {e}")

    def _scan_tar(self, tar_path: Path, prefix: str, result: ScanResult):
        """扫描 TAR 格式压缩包"""
        with tarfile.open(str(tar_path), "r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                result.total_files += 1
                if member.size > self.MAX_FILE_SIZE:
                    continue
                result.scanned_files += 1
                try:
                    f = tf.extractfile(member)
                    if f:
                        data = f.read()
                        display_path = prefix + member.name
                        self._check_data(data, display_path, result)
                except Exception as e:
                    result.errors.append(f"无法读取 {prefix}{member.name}: {e}")

    # ── 文件检测 ──

    def _check_file(self, file_path: Path, display_path: str, result: ScanResult):
        """检测单个文件"""
        try:
            data = file_path.read_bytes()
        except (PermissionError, OSError) as e:
            result.errors.append(f"无法读取 {display_path}: {e}")
            return
        self._check_data(data, display_path, result)

    def _check_data(self, data: bytes, display_path: str, result: ScanResult):
        """检测数据内容"""
        if not data:
            return

        file_size = len(data)
        ext = self._get_extension(display_path)

        # 1. 后缀匹配
        if ext in CERT_EXTENSIONS:
            cert_type = self._guess_type_by_ext(ext)
            result.findings.append(CertFinding(
                file_path=display_path,
                cert_type=cert_type,
                detect_method=DetectMethod.BY_EXTENSION,
                detail=f"标准证书后缀: {ext}",
                file_size=file_size,
            ))
            # 继续检测内容，以确认具体类型
            self._check_content(data, display_path, file_size, result, from_ext_match=True)
            return

        # 2. 内容检测（对所有文件执行）
        self._check_content(data, display_path, file_size, result, from_ext_match=False)

    def _check_content(self, data: bytes, display_path: str, file_size: int,
                       result: ScanResult, from_ext_match: bool):
        """基于内容检测证书"""
        found_by_content = False

        # 2a. PEM 头部检测
        for header, cert_type in PEM_HEADERS:
            idx = data.find(header)
            if idx != -1:
                found_by_content = True
                if not from_ext_match:
                    result.findings.append(CertFinding(
                        file_path=display_path,
                        cert_type=cert_type,
                        detect_method=DetectMethod.BY_PEM_HEADER,
                        detail=f"发现 PEM 头: {header.decode('ascii', errors='replace')}",
                        file_size=file_size,
                        offset=idx,
                    ))
                # 检查是否有多个证书（证书链）
                count = data.count(header)
                if count > 1 and not from_ext_match:
                    result.findings[-1].detail += f" (证书链，共 {count} 个)"

        # 2b. 魔数检测
        if not found_by_content:
            for magic, offset, cert_type, desc in MAGIC_BYTES:
                if len(data) > offset + len(magic) and data[offset:offset + len(magic)] == magic:
                    # ASN.1 SEQUENCE 需要额外验证长度
                    if magic == b"\x30\x82" and len(data) >= 4:
                        claimed_len = struct.unpack(">H", data[2:4])[0] + 4
                        if abs(claimed_len - len(data)) > 16:
                            continue  # 长度不匹配，可能不是DER
                    if not from_ext_match:
                        found_by_content = True
                        result.findings.append(CertFinding(
                            file_path=display_path,
                            cert_type=cert_type,
                            detect_method=DetectMethod.BY_MAGIC_BYTES,
                            detail=desc,
                            file_size=file_size,
                        ))

        # 2c. SSH 公钥检测
        if not found_by_content:
            for prefix in SSH_KEY_PREFIXES:
                if data.startswith(prefix) or data.lstrip().startswith(prefix):
                    if not from_ext_match:
                        result.findings.append(CertFinding(
                            file_path=display_path,
                            cert_type=CertType.SSH_KEY,
                            detect_method=DetectMethod.BY_CONTENT_PATTERN,
                            detail=f"SSH 公钥: {prefix.decode().strip()}",
                            file_size=file_size,
                            risk_level="中",
                        ))
                    found_by_content = True
                    break

        # 2d. 嵌入式证书检测（在非证书文件中查找PEM内容）
        if not found_by_content and not from_ext_match:
            self._check_embedded_certs(data, display_path, file_size, result)

        # 2e. 编码检测（仅对可疑后缀或小文件执行）
        ext = self._get_extension(display_path)
        if not found_by_content and not from_ext_match:
            if ext in SUSPICIOUS_EXTENSIONS or file_size < 100_000:
                self._check_encoded_certs(data, display_path, file_size, result)

    def _check_embedded_certs(self, data: bytes, display_path: str,
                              file_size: int, result: ScanResult):
        """检测嵌入在配置文件、代码等中的证书"""
        # 在非纯二进制文件中搜索
        try:
            text = data.decode("utf-8", errors="ignore")
        except Exception:
            return

        # 检查代码/配置文件中硬编码的证书
        patterns = [
            (r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----", CertType.PRIVATE_KEY, "高"),
            (r"-----BEGIN\s+CERTIFICATE-----", CertType.X509_CERT, "中"),
            (r"-----BEGIN\s+(?:RSA\s+)?PUBLIC\s+KEY-----", CertType.PUBLIC_KEY, "低"),
        ]

        ext = self._get_extension(display_path)
        code_exts = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php",
                     ".c", ".cpp", ".h", ".cs", ".rs", ".sh", ".yaml",
                     ".yml", ".json", ".xml", ".toml", ".env", ".properties",
                     ".conf", ".cfg", ".ini", ".tf", ".hcl"}

        if ext in code_exts:
            for pattern, cert_type, risk in patterns:
                match = re.search(pattern, text)
                if match:
                    result.findings.append(CertFinding(
                        file_path=display_path,
                        cert_type=cert_type,
                        detect_method=DetectMethod.BY_EMBEDDED,
                        detail=f"在代码/配置文件中发现硬编码的 {cert_type.value}",
                        file_size=file_size,
                        risk_level=risk,
                        offset=match.start(),
                    ))

    def _check_encoded_certs(self, data: bytes, display_path: str,
                             file_size: int, result: ScanResult):
        """检测经过编码的证书"""
        # 跳过二进制文件
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            # 尝试 latin-1
            try:
                text = data.decode("latin-1")
            except Exception:
                return

        text_stripped = text.strip()
        if not text_stripped:
            return

        # 3a. 纯 Base64 编码检测
        # 文件内容是否整体为 Base64（去掉空白后）
        b64_clean = re.sub(r"\s+", "", text_stripped)
        if len(b64_clean) >= 64 and re.fullmatch(r"[A-Za-z0-9+/=]+", b64_clean):
            try:
                decoded = base64.b64decode(b64_clean, validate=True)
                if self._looks_like_cert(decoded):
                    result.findings.append(CertFinding(
                        file_path=display_path,
                        cert_type=self._identify_decoded(decoded),
                        detect_method=DetectMethod.BY_BASE64_DECODE,
                        detail="文件内容为 Base64 编码的证书/密钥",
                        file_size=file_size,
                        risk_level="高",
                    ))
                    return
            except Exception:
                pass

        # 3b. Hex 编码检测
        hex_clean = re.sub(r"[\s:,]", "", text_stripped)
        if len(hex_clean) >= 128 and re.fullmatch(r"[0-9a-fA-F]+", hex_clean):
            try:
                decoded = binascii.unhexlify(hex_clean)
                if self._looks_like_cert(decoded):
                    result.findings.append(CertFinding(
                        file_path=display_path,
                        cert_type=self._identify_decoded(decoded),
                        detect_method=DetectMethod.BY_HEX_DECODE,
                        detail="文件内容为 Hex 编码的证书/密钥",
                        file_size=file_size,
                        risk_level="高",
                    ))
                    return
            except Exception:
                pass

        # 3c. URL 编码检测（%2D%2D%2D%2D%2DBEGIN... 模式）
        if "%2D%2D%2D%2D%2DBEGIN" in text_stripped.upper() or "-----BEGIN" in text_stripped:
            return  # 已由 PEM 检测覆盖
        if "%" in text_stripped and len(text_stripped) > 100:
            try:
                decoded = unquote_to_bytes(text_stripped)
                if decoded != data:  # 确实进行了解码
                    for header, cert_type in PEM_HEADERS:
                        if header in decoded:
                            result.findings.append(CertFinding(
                                file_path=display_path,
                                cert_type=cert_type,
                                detect_method=DetectMethod.BY_URL_DECODE,
                                detail="文件内容为 URL 编码的证书/密钥",
                                file_size=file_size,
                                risk_level="高",
                            ))
                            return
            except Exception:
                pass

    # ── 辅助方法 ──

    def _looks_like_cert(self, data: bytes) -> bool:
        """判断解码后的二进制数据是否像证书"""
        if not data or len(data) < 32:
            return False
        # DER 编码的 ASN.1 SEQUENCE
        if data[0:1] == b"\x30" and data[1:2] in (b"\x82", b"\x83", b"\x81"):
            return True
        # PEM 头
        for header, _ in PEM_HEADERS:
            if header in data:
                return True
        # JKS/JCEKS 魔数
        if data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
            return True
        return False

    def _identify_decoded(self, data: bytes) -> CertType:
        """识别解码后数据的证书类型"""
        for header, cert_type in PEM_HEADERS:
            if header in data:
                return cert_type
        if data[:4] == b"\xfe\xed\xfe\xed":
            return CertType.JKS
        if data[:4] == b"\xce\xce\xce\xce":
            return CertType.JCEKS
        if data[0:1] == b"\x30":
            return CertType.DER_ENCODED
        return CertType.X509_CERT

    def _get_extension(self, path: str) -> str:
        """获取文件后缀（小写）"""
        name = path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        # 处理双重后缀 (e.g., .tar.gz)
        if "." in name:
            idx = name.rfind(".")
            return name[idx:].lower()
        return ""

    def _guess_type_by_ext(self, ext: str) -> CertType:
        """根据后缀猜测证书类型"""
        mapping = {
            ".pem": CertType.X509_CERT,
            ".crt": CertType.X509_CERT,
            ".cer": CertType.X509_CERT,
            ".cert": CertType.X509_CERT,
            ".ca-bundle": CertType.X509_CERT,
            ".der": CertType.DER_ENCODED,
            ".asn1": CertType.DER_ENCODED,
            ".key": CertType.PRIVATE_KEY,
            ".priv": CertType.PRIVATE_KEY,
            ".privkey": CertType.PRIVATE_KEY,
            ".private": CertType.PRIVATE_KEY,
            ".p12": CertType.PKCS12,
            ".pfx": CertType.PKCS12,
            ".p7b": CertType.PKCS7,
            ".p7c": CertType.PKCS7,
            ".p7s": CertType.PKCS7,
            ".jks": CertType.JKS,
            ".keystore": CertType.JKS,
            ".truststore": CertType.JKS,
            ".jceks": CertType.JCEKS,
            ".bks": CertType.JKS,
            ".csr": CertType.CSR,
            ".req": CertType.CSR,
            ".crl": CertType.CRL,
            ".pub": CertType.SSH_KEY,
            ".asc": CertType.PGP_KEY,
            ".gpg": CertType.PGP_KEY,
            ".pgp": CertType.PGP_KEY,
        }
        return mapping.get(ext, CertType.X509_CERT)


# ─── 报告输出 ──────────────────────────────────────────────────────────────────

def print_report(result: ScanResult):
    """打印人类可读的检测报告"""
    print("=" * 72)
    print("  软件包证书检查报告")
    print("=" * 72)
    print(f"  扫描目标: {result.target}")
    print(f"  文件总数: {result.total_files}")
    print(f"  已扫描:   {result.scanned_files}")
    print(f"  发现问题: {len(result.findings)}")
    print("=" * 72)

    if not result.findings:
        print("\n  [通过] 未发现证书或密钥文件\n")
    else:
        # 按风险等级排序：高 > 中 > 低
        risk_order = {"高": 0, "中": 1, "低": 2}
        sorted_findings = sorted(result.findings, key=lambda f: risk_order.get(f.risk_level, 9))

        # 去重（同一文件可能被多种方式检测到）
        seen = set()
        unique_findings = []
        for f in sorted_findings:
            key = (f.file_path, f.cert_type)
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        print()
        for i, finding in enumerate(unique_findings, 1):
            risk_marker = {"高": "[!]", "中": "[~]", "低": "[-]"}.get(finding.risk_level, "[?]")
            print(f"  {risk_marker} #{i}")
            print(f"      文件: {finding.file_path}")
            print(f"      类型: {finding.cert_type.value}")
            print(f"      检测: {finding.detect_method.value}")
            print(f"      说明: {finding.detail}")
            print(f"      风险: {finding.risk_level}")
            if finding.file_size:
                size_str = _human_size(finding.file_size)
                print(f"      大小: {size_str}")
            print()

        # 统计摘要
        high = sum(1 for f in unique_findings if f.risk_level == "高")
        medium = sum(1 for f in unique_findings if f.risk_level == "中")
        low = sum(1 for f in unique_findings if f.risk_level == "低")
        print("-" * 72)
        print(f"  风险统计: 高={high}  中={medium}  低={low}")
        print("-" * 72)

    if result.errors:
        print(f"\n  扫描错误 ({len(result.errors)}):")
        for err in result.errors[:10]:
            print(f"    - {err}")
        if len(result.errors) > 10:
            print(f"    ... 以及 {len(result.errors) - 10} 个其他错误")

    print()


def _human_size(size: int) -> str:
    """格式化文件大小"""
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}" if unit != "B" else f"{size} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def print_json(result: ScanResult):
    """输出 JSON 格式结果"""
    import json
    # 去重
    seen = set()
    unique = []
    for f in result.findings:
        key = (f.file_path, f.cert_type)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    result.findings = unique
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))


# ─── CLI 入口 ──────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="检查软件包中是否包含证书/密钥文件",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s ./my-project           扫描目录
  %(prog)s app-1.0.jar            扫描 JAR 包
  %(prog)s release.tar.gz         扫描 tar.gz 包
  %(prog)s ./dist --json          JSON 格式输出
  %(prog)s package.zip -v         详细模式
        """,
    )
    parser.add_argument("target", help="要扫描的目录路径或压缩包文件")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出结果")
    parser.add_argument("-v", "--verbose", action="store_true", help="详细输出模式")

    args = parser.parse_args()

    checker = CertChecker(verbose=args.verbose)
    result = checker.scan(args.target)

    if args.json:
        print_json(result)
    else:
        print_report(result)

    # 如果发现高风险项，返回非零退出码（方便CI集成）
    high_risk = any(f.risk_level == "高" for f in result.findings)
    sys.exit(1 if high_risk else 0)


if __name__ == "__main__":
    main()
