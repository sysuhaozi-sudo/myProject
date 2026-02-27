# 安全漏洞扫描报告

**项目**: myProject（对联检测工具）
**扫描文件**: `index.html`
**扫描日期**: 2026-02-27

---

## 漏洞汇总

| 编号 | 严重程度 | 类型 | 位置 |
|------|---------|------|------|
| VUL-01 | 🔴 高危 | XSS（跨站脚本） | `renderCharRow()`, `dzRowsHtml`, `toneHtml` |
| VUL-02 | 🟡 中危 | 第三方 CDN 无完整性校验（SRI 缺失） | `<head>` 第 7 行 |
| VUL-03 | 🟢 低危 | 缺少内容安全策略（CSP） | 全局 |
| VUL-04 | 🟢 低危 | 用户输入无长度限制 | `<textarea>` 元素 |
| VUL-05 | ℹ️  信息 | 内联事件处理器（onclick） | `<button>` 第 205–207 行 |

---

## 详细描述

### VUL-01 🔴 高危 — XSS（跨站脚本）via `innerHTML`

**影响位置**：
- `index.html` 第 449 行 — `renderCharRow()` 函数
- `index.html` 第 486 行 — `toneHtml` 中 `c.desc` 字段
- `index.html` 第 492、494 行 — `dzRowsHtml` 表格单元格
- `index.html` 第 354–356 行 — `checkTone()` 的 `desc` 字段（包含 `shang.at(-1)` / `xia.at(-1)`）
- `index.html` 第 409–410 行 — `checkDuizhang()` 中叠字 `desc` 字段

**漏洞描述**：
`analyze()` 函数从 `<textarea>` 中读取用户输入后，**未经任何 HTML 实体转义**，直接通过模板字符串插值拼接到 HTML 字符串中，最终赋值给 `el.innerHTML`。

**数据流追踪**：
```
用户输入 (textarea.value)
  → shang / xia 变量
    → renderCharRow(shang, ...) 中 ${ch} （第 449 行）
    → checkTone 的 desc 字段中 ${shang.at(-1)} （第 354 行）
    → checkDuizhang 的 desc 字段中 ${sRep.join('、')} （第 409 行）
    → dzRowsHtml 中 ${r.sc} / ${r.xc} （第 492、494 行）
  → el.innerHTML = `...${未转义用户数据}...`  ← XSS 注入点
```

**攻击示例**：

1. 在上联输入框中输入包含 HTML 特殊字符的文本（如 `<`、`>`、`"`、`&`），这些字符会被逐个插入 innerHTML，导致 HTML 结构破坏。
2. 若浏览器解析器对畸形 HTML 进行异常恢复，可能触发脚本执行。
3. 输入字符 `<`：生成 `<span class="char-glyph"><</span>`，在 HTML 解析器中会创建非预期的标签上下文。

**修复建议**：

```javascript
// 添加 HTML 实体转义辅助函数
function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// 修复 renderCharRow 中的注入点（第 449 行）
// 修改前:
return `...<span class="char-glyph">${ch}</span>...`;
// 修改后:
return `...<span class="char-glyph">${escapeHtml(ch)}</span>...`;

// 修复 dzRowsHtml 中的注入点（第 492、494 行）
// 修改前:
`<td class="char">${r.sc}</td>`
// 修改后:
`<td class="char">${escapeHtml(r.sc)}</td>`
```

同时应在 `checkTone()` 和 `checkDuizhang()` 函数中，对所有拼入 `desc` 字段的用户字符调用 `escapeHtml()`。

---

### VUL-02 🟡 中危 — 第三方 CDN 无子资源完整性校验（SRI 缺失）

**影响位置**：`index.html` 第 7 行

```html
<link href="https://fonts.googleapis.com/css2?family=Noto+Serif+SC:wght@400;600;700;900&display=swap" rel="stylesheet">
```

**漏洞描述**：
页面从 Google Fonts CDN 加载外部样式表，但未配置 `integrity`（SRI）属性。若 CDN 遭到供应链攻击或 DNS 劫持，攻击者可注入恶意 CSS，实现数据窃取（如通过 CSS 选择器提取用户输入内容）。

**额外风险**：加载第三方 CDN 会将用户 IP 地址发送至 Google，存在隐私泄露问题。

**修复建议**：

1. **优先方案**：将字体文件下载至本地并自托管，消除对外部 CDN 的依赖。
2. **备选方案**：为动态 CDN 链接添加 SRI 校验（注意：Google Fonts 使用动态 URL，SRI 适用性有限，本地托管更为安全）。

---

### VUL-03 🟢 低危 — 缺少内容安全策略（CSP）

**影响位置**：`<head>` 元素（全局缺失）

**漏洞描述**：
页面未配置任何内容安全策略（无 `Content-Security-Policy` HTTP 头，也无等效的 `<meta http-equiv>` 标签），导致若 XSS 得以触发（见 VUL-01），攻击脚本将在无任何限制的情况下执行，可完整访问 `document.cookie`、DOM 等敏感资源。

**修复建议**：

在 `<head>` 中添加 CSP meta 标签（如页面部署于 Web 服务器，建议通过 HTTP 响应头设置）：

```html
<meta http-equiv="Content-Security-Policy"
      content="default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline';">
```

> 注：如同时修复 VUL-01（消除 innerHTML XSS），CSP 可配置得更为严格，去掉 `'unsafe-inline'`。

---

### VUL-04 🟢 低危 — 用户输入无长度限制

**影响位置**：`index.html` 第 196 行和第 200 行的 `<textarea>` 元素

**漏洞描述**：
两个 `<textarea>` 元素均未设置 `maxlength` 属性。用户可输入任意长度的文本，导致：
- 极长输入时，`[...text].map()` 逐字迭代产生大量 DOM 节点，引发页面卡顿甚至浏览器崩溃（类拒绝服务）。
- 内存占用过高。

**修复建议**：

```html
<!-- 对联一般不超过 30 字，建议限制 maxlength -->
<textarea id="shang" maxlength="50" placeholder="请输入上联，如：春回大地千山秀"></textarea>
<textarea id="xia"   maxlength="50" placeholder="请输入下联，如：日暖神州万木荣"></textarea>
```

同时在 `analyze()` 函数中增加服务端验证（如有后端）或前端长度校验：

```javascript
if (shang.length > 50 || xia.length > 50) {
  el.innerHTML = '<div class="error-msg">⚠ 输入超过长度限制（最多50字）</div>';
  el.className = 'result-section show';
  return;
}
```

---

### VUL-05 ℹ️ 信息 — 内联事件处理器（onclick）

**影响位置**：`index.html` 第 205–207 行

```html
<button class="btn btn-primary" onclick="analyze()">开 始 检 测</button>
<button class="btn btn-secondary" onclick="loadExample()">示 例</button>
<button class="btn btn-secondary" onclick="clearAll()">清 空</button>
```

**漏洞描述**：
使用 `onclick` 内联属性事件处理器，依赖全局函数名，与严格的 CSP（不含 `'unsafe-inline'`）不兼容，且不符合现代前端安全最佳实践。

**修复建议**：
改用 `addEventListener` 绑定事件：

```javascript
document.querySelector('.btn-primary').addEventListener('click', analyze);
```

---

## 修复优先级建议

| 优先级 | 漏洞 | 原因 |
|--------|------|------|
| 立即修复 | VUL-01 (XSS) | 直接影响用户安全，可能导致脚本注入 |
| 尽快修复 | VUL-02 (SRI) | 供应链攻击风险，影响所有用户 |
| 计划修复 | VUL-03 (CSP) | 纵深防御，降低 XSS 影响 |
| 计划修复 | VUL-04 (长度) | 防止潜在的 DoS 问题 |
| 低优先级 | VUL-05 (onclick) | 代码质量问题，CSP 兼容性 |

---

## 安全开发建议

1. **永远不要信任用户输入**：所有来自用户的数据在插入 DOM 前必须进行 HTML 实体转义，或改用 `textContent` / `createTextNode` 等安全 API。
2. **最小权限原则**：配置严格的 CSP，限制可执行脚本的来源。
3. **自托管第三方资源**：减少对外部 CDN 的依赖，消除供应链风险。
4. **输入验证**：在客户端和服务端同时限制输入长度和格式。
