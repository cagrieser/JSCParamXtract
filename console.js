javascript:(function() {
    /* 1. AYARLAR & FİLTRELER */
    const CONFIG = {
        excludedExt: ['.png', '.jpg', '.jpeg', '.svg', '.gif', '.css', '.woff', '.woff2', '.ttf', '.ico', '.json'],
        ignoreShortParams: true 
    };

    const WAF_SIGNATURES = {
        'Cloudflare': /cf-ray|__cfduid|cf-cache-status/i,
        'AWS WAF': /x-amz-cf-id|x-amzn-trace-id/i,
        'Akamai': /akamai|x-akamai/i,
        'F5 BIG-IP': /bigip|bi|TS[a-zA-Z0-9]{8}/,
        'Incapsula': /incap_ses|visid_incap/i,
        'Imperva': /x-cdn/i,
        'Nginx': /nginx/i,
        'Apache': /apache/i
    };

    const DATA = {
        endpoints: new Set(),
        fullUrls: new Set(),
        params: new Set(),
        secrets: new Set(),
        files: new Set(),
        forms: [],
        waf: [],
        tech: []
    };

    /* 2. ANALİZ MOTORU */
    fetch(window.location.href, { method: 'HEAD' }).then(r => {
        r.headers.forEach((val, key) => {
            if (key.match(/server|x-powered-by/i)) DATA.tech.push(`${key}: ${val}`);
            for (let [waf, regex] of Object.entries(WAF_SIGNATURES)) {
                if (regex.test(key) || regex.test(val)) {
                    if (!DATA.waf.includes(waf)) DATA.waf.push(waf);
                }
            }
        });
        startScan();
    }).catch(() => startScan());

    function startScan() {
        // A. DOM ANALİZİ (Kesin Linkler)
        document.querySelectorAll('a, area, base, link, form').forEach(el => {
            const href = el.getAttribute('href') || el.getAttribute('action');
            if (href) processUrl(href);
        });

        // B. Script Analizi
        const scripts = Array.from(document.scripts);
        let contentQueue = [document.documentElement.outerHTML];
        
        let pending = 0;
        scripts.forEach(s => {
            if (s.src && !s.src.startsWith('chrome-extension')) {
                DATA.files.add(s.src); 
                pending++;
                fetch(s.src).then(r => r.text()).then(t => {
                    contentQueue.push(t);
                    if (--pending === 0) processQueue(contentQueue);
                }).catch(() => { if (--pending === 0) processQueue(contentQueue); });
            } else {
                contentQueue.push(s.innerHTML);
            }
        });
        if (pending === 0) processQueue(contentQueue);
    }

    // YENİ: Çöp URL Filtresi
    function isJunk(url) {
        if (!url) return true;
        const u = url.toLowerCase();
        // 1. SVG/XML kalıntıları (%3c = <, %3e = >)
        if (u.includes('%3c') || u.includes('%3e') || u.includes('<') || u.includes('>')) return true;
        // 2. Data URI
        if (u.startsWith('data:') || u.startsWith('blob:')) return true;
        // 3. Gereksiz JS fonksiyonları
        if (u.startsWith('javascript:') || u.startsWith('mailto:') || u.startsWith('tel:')) return true;
        // 4. CSS ID/Class selectorları
        if (u.startsWith('#')) return true;
        // 5. Statik dosya uzantıları
        if (CONFIG.excludedExt.some(e => u.split('?')[0].endsWith(e))) return true;
        
        return false;
    }

    function processUrl(url) {
        if (isJunk(url)) return;

        // Parametreleri ayıkla
        if (url.includes('?')) {
            const qs = url.split('?')[1];
            if (qs) {
                qs.split('&').forEach(pair => {
                    const [key, val] = pair.split('=');
                    if (key && !key.includes('.') && (!CONFIG.ignoreShortParams || key.length > 1)) {
                        DATA.params.add(key);
                    }
                });
            }
        }

        // Full URL oluştur
        let fullUrl;
        try {
            // Relative path ise origin ekle
            fullUrl = url.startsWith('http') ? url : new URL(url, window.location.origin).href;
        } catch(e) {
            fullUrl = url;
        }

        DATA.endpoints.add(url);
        DATA.fullUrls.add(fullUrl);
    }

    function processQueue(contents) {
        // Regexler
        const rxParam = /[?&]([a-zA-Z0-9_\-]{2,50})=([^&#"'\s]+)/g;
        const rxSecret = /(?:\"|\')([a-zA-Z0-9_\-]{30,128})(?:\"|\')/g;
        // Endpoint Regex (Biraz daha kısıtlandı)
        const rxPath = /(?:\"|\')((?:\/|https?:\/\/)[a-zA-Z0-9_\-\.\/\?\=\&\%]+)(?:\"|\')/g;

        contents.forEach(text => {
            // A. Endpoints
            let paths = text.matchAll(rxPath);
            for (let m of paths) {
                processUrl(m[1]);
            }

            // B. Parameters
            let params = text.matchAll(rxParam);
            for (let m of params) {
                let key = m[1];
                if (key.includes('.')) continue;
                if (CONFIG.ignoreShortParams && key.length < 2) continue; 
                DATA.params.add(key);
            }

            // C. Secrets
            let secrets = text.matchAll(rxSecret);
            for (let m of secrets) {
                let s = m[1];
                if (s.includes('/') || s.includes('.')) continue;
                DATA.secrets.add(s);
            }
        });

        // Form Analizi
        document.querySelectorAll('form').forEach(f => {
            let inputs = Array.from(f.querySelectorAll('input, select, textarea')).map(i => i.name).filter(Boolean);
            DATA.forms.push({
                method: f.method.toUpperCase(),
                action: f.action || 'Unknown',
                inputs: inputs.join(', ')
            });
            inputs.forEach(i => {
                if (!i.includes('.')) DATA.params.add(i);
            });
        });

        renderDashboard();
    }

    /* 3. DASHBOARD RENDER */
    function renderDashboard() {
        const win = window.open("", "_blank");
        if (!win) return alert("Pop-up blocked! Lütfen izin verin.");

        const css = `
            :root { --bg: #050505; --panel: #111; --border: #333; --accent: #00ffcc; --text: #ddd; --danger: #ff3860; --link: #3298dc; }
            body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', monospace; margin: 0; padding: 20px; font-size: 14px; }
            .top-bar { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid var(--border); padding-bottom: 15px; margin-bottom: 20px; }
            h1 { color: var(--accent); margin: 0; font-size: 24px; text-transform: uppercase; letter-spacing: 1px; }
            .badge { padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; margin-left: 10px; }
            .badge-danger { background: var(--danger); color: white; }
            .badge-safe { background: #23d160; color: #000; }
            .tech-tag { border: 1px solid var(--accent); color: var(--accent); padding: 2px 6px; font-size: 11px; margin-right: 5px; }
            .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(450px, 1fr)); gap: 20px; }
            .card { background: var(--panel); border: 1px solid var(--border); border-radius: 6px; overflow: hidden; display: flex; flex-direction: column; height: 400px; }
            .card-head { background: #1a1a1a; padding: 10px 15px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }
            .card-title { font-weight: bold; color: #fff; }
            .count { background: #333; padding: 2px 8px; border-radius: 10px; font-size: 11px; color: #aaa; margin-left: 8px; }
            .card-body { overflow-y: auto; padding: 0; flex-grow: 1; }
            .list-item { padding: 8px 15px; border-bottom: 1px solid #222; word-break: break-all; font-family: Consolas, monospace; font-size: 12px; color: #bbb; display: block; text-decoration: none; }
            .list-item:hover { background: #222; color: #fff; }
            .col-param { color: #ff79c6; }
            .col-token { color: #f1fa8c; }
            .col-url { color: #8be9fd; }
            .copy-btn { background: transparent; border: 1px solid #555; color: #888; cursor: pointer; padding: 3px 8px; font-size: 10px; border-radius: 3px; transition: 0.2s; }
            .copy-btn:hover { border-color: var(--accent); color: var(--accent); }
        `;

        const wafBadge = DATA.waf.length > 0 
            ? `<span class="badge badge-danger">WAF DETECTED: ${DATA.waf.join(', ')}</span>` 
            : `<span class="badge badge-safe">NO WAF DETECTED</span>`;
        const techHtml = DATA.tech.map(t => `<span class="tech-tag">${t}</span>`).join('');

        const createCard = (title, items, type = 'text') => {
            // Filtreleme: Boş veya çok kısa olanları render etme
            items = items.filter(i => i.length > 1);
            const rawData = items.join('\\n').replace(/'/g, "\\'");
            let listHtml = items.map(i => {
                if (type === 'link') return `<a href="${i}" target="_blank" class="list-item col-url">${i}</a>`;
                if (type === 'token') return `<div class="list-item col-token">${i}</div>`;
                if (type === 'param') return `<div class="list-item col-param">${i}</div>`;
                return `<div class="list-item">${i}</div>`;
            }).join('');
            
            return `
            <div class="card">
                <div class="card-head">
                    <div><span class="card-title">${title}</span> <span class="count">${items.length}</span></div>
                    <button class="copy-btn" onclick="navigator.clipboard.writeText('${rawData}')">COPY ALL</button>
                </div>
                <div class="card-body">${listHtml}</div>
            </div>`;
        };

        const html = `
        <!DOCTYPE html>
        <html>
        <head><title>Recon: ${location.hostname}</title><style>${css}</style></head>
        <body>
            <div class="top-bar">
                <div>
                    <h1>TARGET: ${location.hostname}</h1>
                    <div style="margin-top:5px">${techHtml}</div>
                </div>
                ${wafBadge}
            </div>
            
            <div class="grid">
                ${createCard('POTENTIAL SECRETS', Array.from(DATA.secrets), 'token')}
                ${createCard('FULL ENDPOINTS', Array.from(DATA.fullUrls), 'link')}
                ${createCard('UNIQUE PATHS', Array.from(DATA.endpoints).sort())}
                ${createCard('PARAMETERS', Array.from(DATA.params).sort(), 'param')}
                ${createCard('DETECTED FILES', Array.from(DATA.files), 'link')}
                
                <div class="card">
                    <div class="card-head"><span class="card-title">FORMS</span> <span class="count">${DATA.forms.length}</span></div>
                    <div class="card-body">
                        ${DATA.forms.map(f => `
                            <div class="list-item">
                                <strong style="color:var(--accent)">${f.method}</strong> ${f.action}<br>
                                <span style="opacity:0.6">> Inputs: ${f.inputs}</span>
                            </div>
                        `).join('')}
                    </div>
                </div>
            </div>
        </body>
        </html>`;

        win.document.write(html);
        win.document.close();
    }
})();