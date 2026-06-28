# JSConsoleParamExtract

*A lightweight script that scrapes and extracts runtime parameters straight from your pasted JavaScript-console snippets.*  

---

## ✨  Features
- **One-shot recon:** paste the **console.js** contents into any page’s DevTools Console and get an instant reconnaissance dashboard in a new tab.  
- **Endpoint harvesting:** crawls anchors, forms, `script` tags and inline code to list **unique paths** & **full URLs** (relative paths are resolved against the current origin).  
- **Parameter discovery:** collects query-string keys, form fields, JSON keys inside scripts and highlights duplicates.  
- **Secret finder:** regex-based search for high-entropy tokens (30–128 chars) that may reveal API keys, JWTs or IDs.  
- **WAF & tech fingerprinting:** inspects response headers for Cloudflare, AWS WAF, Akamai, etc., and grabs `Server` / `X-Powered-By` values.  
- **File & asset list:** enumerates external JavaScript files it fetched during analysis.  
- **Form inventory:** shows method, action and input names for every `<form>` element.  
- **Copy-all buttons:** quickly copy any card’s data to the clipboard (great for Burp Suite or Postman).  
- **Pop-up dashboard:** colour-coded, keyboard-friendly UI—no external CSS/JS deps.

---

## 🚀  Quick Start

1. Clone or download this repo.  
2. Open the target website in your browser.  
3. Press **F12** (or `Ctrl ⇧ I`) to open **DevTools → Console**.  
4. Open `console.js`, copy **all** its contents, paste into the Console and hit **Enter**.  
5. Allow the pop-up. A new tab/window titled **“Recon: &lt;hostname&gt;”** appears with your results. ✔️

> **Bookmarklet option:**  
> Add a new bookmark whose URL is exactly the content of **console.js** (it already starts with `javascript:(function(){…})();`). Click it whenever you’re on a page you want to scan.

---

## ⚙️  Configuration

Inside the script you’ll find a `CONFIG` object:

```js
const CONFIG = {
  excludedExt: ['.png','.jpg','.svg','.gif','.css','.woff','.json'],
  ignoreShortParams: true // skip single-character keys
};
