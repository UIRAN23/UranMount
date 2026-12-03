// UranMount Material Design 3 WebUI

const UM_DATA = "/data/adb/uranmount";
const MOD_BASE = "/data/adb/modules/nomount";
const EXCLUSIONS_FILE = `${UM_DATA}/exclusions.json`;
const DISABLE_FILE = `${UM_DATA}/disable`;
const ISOLATED_FILE = `${UM_DATA}/.block_isolated_uids`;
const RUNTIME_FILE = `${UM_DATA}/runtime.json`;

const UM_CMD_PREFIX = 'B=/data/adb/modules/nomount/bin/uranmount; [ -x "$B" ] || B=/data/adb/metamodule/bin/uranmount; "$B"';

const ICONS = {
    home: 'M240-200h120v-240h240v240h120v-360L480-740 240-560v360Zm-80 80v-480l320-240 320 240v480H520v-240h-80v240H160Zm320-350Z',
    extension: 'M320-160q-33 0-56.5-23.5T240-240v-120q-33 0-56.5-23.5T160-440q0-33 23.5-56.5T240-520v-120q0-33 23.5-56.5T320-720h120q0-33 23.5-56.5T520-800q33 0 56.5 23.5T600-720h120q33 0 56.5 23.5T800-640v120q33 0 56.5 23.5T880-440q0 33-23.5 56.5T800-360v120q0 33-23.5 56.5T720-160H600q0-33-23.5-56.5T520-240q-33 0-56.5 23.5T440-160H320Zm0-80h82q17-37 49.5-58.5T520-320q36 0 68.5 21.5T638-240h82v-160h40q17 0 28.5-11.5T800-440q0-17-11.5-28.5T760-480h-40v-160H560v-40q0-17-11.5-28.5T520-760q-17 0-28.5 11.5T480-720v40H320v160h-40q-17 0-28.5 11.5T240-440q0 17 11.5 28.5T280-400h40v160Z',
    visibility_off: 'm644-428-58-58q9-47-27-88t-93-32l-58-58q17-8 34.5-12t37.5-4q75 0 127.5 52.5T660-500q0 20-4 37.5T644-428Zm128 126-58-56q38-29 67.5-63.5T832-500q-50-101-143.5-160.5T480-720q-29 0-57 4t-55 12l-62-62q41-17 84-25.5t90-8.5q151 0 269 83.5T920-500q-23 59-60.5 109.5T772-302Zm20 246L624-222q-35 11-70.5 16.5T480-200q-151 0-269-83.5T40-500q21-53 53-98.5t73-81.5L56-792l56-56 736 736-56 56ZM222-624q-29 26-53 57t-41 67q50 101 143.5 160.5T480-280q20 0 39-2.5t39-5.5l-36-38q-11 3-21 4.5t-21 1.5q-75 0-127.5-52.5T300-500q0-11 1.5-21t4.5-21l-84-82Z',
    settings: 'm370-80-16-128q-13-5-24.5-12T307-235l-119 50L78-375l103-78q-1-7-1-13.5v-27q0-6.5 1-13.5L78-585l110-190 119 50q11-8 23-15t24-12l16-128h220l16 128q13 5 24.5 12t22.5 15l119-50 110 190-103 78q1 7 1 13.5v27q0 6.5-2 13.5l103 78-110 190-118-50q-11 8-23 15t-24 12L590-80H370Zm112-260q58 0 99-41t41-99q0-58-41-99t-99-41q-59 0-99.5 41T342-480q0 58 40.5 99t99.5 41Z',
    refresh: 'M480-160q-134 0-227-93t-93-227q0-134 93-227t227-93q69 0 132 28.5T720-690v-110h80v280H520v-80h168q-32-56-87.5-88T480-720q-100 0-170 70t-70 170q0 100 70 170t170 70q77 0 139-44t87-116h84q-28 106-114 173t-196 67Z',
    check_circle: 'm424-296 282-282-56-56-226 226-114-114-56 56 170 170Zm56 216q-83 0-156-31.5T197-197q-54-54-85.5-127T80-480q0-83 31.5-156T197-763q54-54 127-85.5T480-880q83 0 156 31.5T763-763q54 54 85.5 127T880-480q0 83-31.5 156T763-197q-54 54-127 85.5T480-80Z',
    error: 'M480-280q17 0 28.5-11.5T520-320q0-17-11.5-28.5T480-360q-17 0-28.5 11.5T440-320q0 17 11.5 28.5T480-280Zm-40-160h80v-240h-80v240Zm40 360q-83 0-156-31.5T197-197q-54-54-85.5-127T80-480q0-83 31.5-156T197-763q54-54 127-85.5T480-880q83 0 156 31.5T763-763q54 54 85.5 127T880-480q0 83-31.5 156T763-197q-54 54-127 85.5T480-80Z',
    memory: 'M360-360v-240h240v240H360Zm80-80h80v-80h-80v80Zm-80 320v-80h-80q-33 0-56.5-23.5T200-280v-80h-80v-80h80v-80h-80v-80h80v-80q0-33 23.5-56.5T280-760h80v-80h80v80h80v-80h80v80h80q33 0 56.5 23.5T760-680v80h80v80h-80v80h80v80h-80v80q0 33-23.5 56.5T680-200h-80v80h-80v-80h-80v80h-80Zm320-160v-400H280v400h400Z',
    account_tree: 'M600-200v-40h-80q-33 0-56.5-23.5T440-320v-320h-80v40q0 33-23.5 56.5T280-520H160q-33 0-56.5-23.5T80-600v-160q0-33 23.5-56.5T160-840h120q33 0 56.5 23.5T360-760v40h240v-40q0-33 23.5-56.5T680-840h120q33 0 56.5 23.5T880-760v160q0 33-23.5 56.5T800-520H680q-33 0-56.5-23.5T600-600v-40h-80v320h80v-40q0-33 23.5-56.5T680-440h120q33 0 56.5 23.5T880-360v160q0 33-23.5 56.5T800-120H680q-33 0-56.5-23.5T600-200Z',
    speed: 'M418-340q24 24 62 23.5t56-27.5l224-336-336 224q-27 18-28.5 55t22.5 61Zm62-460q59 0 113.5 16.5T696-734l-76 48q-33-17-68.5-25.5T480-720q-133 0-226.5 93.5T160-400q0 42 11.5 83t32.5 77h552q23-38 33.5-79t10.5-85q0-36-8.5-70T766-540l48-76q30 47 47.5 100T880-406q0 62-18 122t-52 110q-11 17-28 25.5t-37 8.5H215q-20 0-37-8.5T150-174q-35-51-52.5-110T80-400q0-83 31.5-156T197-683q54-54 127-85.5T480-800Z',
    layers: 'M480-118 120-398l66-50 294 228 294-228 66 50-360 280Zm0-202L120-600l360-280 360 280-360 280Z',
    shield: 'M480-80q-139-35-229.5-159.5T160-516v-244l320-120 320 120v244q0 152-90.5 276.5T480-80Zm0-84q104-33 172-132t68-220v-189l-240-90-240 90v189q0 121 68 220t172 132Z',
    tag: 'M240-160q-33 0-56.5-23.5T160-240v-240q0-17 6-31.5t18-25.5l280-280q11-11 25.5-17t30.5-6h200q33 0 56.5 23.5T800-760v200q0 16-6 30.5T777-504L497-224q-11 11-25.5 17T440-200H240Zm400-440q25 0 42.5-17.5T700-660q0-25-17.5-42.5T640-720q-25 0-42.5 17.5T580-660q0 25 17.5 42.5T640-600Z',
    smartphone: 'M280-40q-33 0-56.5-23.5T200-120v-720q0-33 23.5-56.5T280-920h400q33 0 56.5 23.5T760-840v720q0 33-23.5 56.5T680-40H280Zm0-120v40h400v-40H280Zm0-80h400v-480H280v480Zm0-560h400v-40H280v40Z',
    settings_suggest: 'm760-480-60-140-140-60 140-60 60-140 60 140 140 60-140 60-60 140ZM320-120l-16-94q-12-5-22-11t-19-14l-90 36-74-128 76-58q-2-11-2-23t2-23l-76-58 74-128 90 36q9-8 19-14t22-11l16-94h148l16 94q12 5 22 11t19 14l90-36 74 128-76 58q2 11 2 23t-2 23l76 58-74 128-90-36q-9 8-19 14t-22 11l-16 94H320Zm74-200q33 0 56.5-23.5T474-400q0-33-23.5-56.5T394-480q-33 0-56.5 23.5T314-400q0 33 23.5 56.5T394-320Z',
    terminal: 'M160-160q-33 0-56.5-23.5T80-240v-480q0-33 23.5-56.5T160-800h640q33 0 56.5 23.5T880-720v480q0 33-23.5 56.5T800-160H160Zm0-80h640v-400H160v400Zm140-40-56-56 103-104-104-104 57-56 160 160-160 160Zm180 0v-80h240v80H480Z',
    search: 'M784-120 532-372q-30 24-69 38t-83 14q-109 0-184.5-75.5T120-580q0-109 75.5-184.5T380-840q109 0 184.5 75.5T640-580q0 44-14 83t-38 69l252 252-56 56ZM380-400q75 0 127.5-52.5T560-580q0-75-52.5-127.5T380-760q-75 0-127.5 52.5T200-580q0 75 52.5 127.5T380-400Z',
};

function renderIcon(el) {
    const name = el.textContent.trim();
    const d = ICONS[name];
    if (!d) return;
    el.innerHTML = `<svg viewBox="0 -960 960 960" aria-hidden="true"><path d="${d}"/></svg>`;
}

customElements.define('md-icon', class extends HTMLElement {
    connectedCallback() { renderIcon(this); }
});

function setHeroIcon(name) {
    const el = document.getElementById('hero-icon');
    if (el) {
        el.textContent = name;
        renderIcon(el);
    }
}

let _cbId = 0;
function exec(cmd) {
    return new Promise((resolve) => {
        const key = `_um_cb_${Date.now()}_${_cbId++}`;
        const cleanup = () => { delete window[key]; };
        window[key] = (errno, stdout, stderr) => {
            cleanup();
            resolve({ errno, stdout: stdout || '', stderr: stderr || '' });
        };
        try {
            if (typeof ksu !== 'undefined' && ksu.exec) {
                ksu.exec(cmd, '{}', key);
            } else {
                cleanup();
                resolve({ errno: 1, stdout: '', stderr: 'ksu unavailable' });
            }
        } catch (e) {
            cleanup();
            resolve({ errno: 1, stdout: '', stderr: String(e) });
        }
    });
}

function showToast(msg) {
    if (typeof ksu !== 'undefined' && ksu.toast) {
        try { ksu.toast(msg); } catch {}
    }
}

const shellQuote = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
const runUm = (args) => exec(`${UM_CMD_PREFIX} ${args}`);

// Localization with automatic system language detection
let dict = {};
let activeLang = 'en';

function detectSystemLang() {
    const nav = (navigator.language || (navigator.languages && navigator.languages[0]) || 'en').toLowerCase();
    return nav.startsWith('ru') ? 'ru' : 'en';
}

function t(key, vars) {
    let str = dict[key] || key;
    if (vars) {
        for (const [k, v] of Object.entries(vars)) {
            str = str.replace(new RegExp(`{{\\s*${k}\\s*}}`, 'g'), String(v));
        }
    }
    return str;
}

async function applyLanguage(pref) {
    const chosen = (pref === 'auto' || !pref) ? detectSystemLang() : pref;
    activeLang = (chosen === 'ru' || chosen === 'en') ? chosen : 'en';
    localStorage.setItem('um_lang_pref', pref || 'auto');

    try {
        const res = await fetch(`./locales/${activeLang}.json`);
        dict = res.ok ? await res.json() : {};
    } catch {
        dict = {};
    }

    document.documentElement.lang = activeLang;
    document.querySelectorAll('[data-i18n]').forEach((el) => {
        const k = el.dataset.i18n;
        if (!(k in dict)) return;
        if ('placeholder' in el) el.placeholder = t(k);
        else el.textContent = t(k);
    });
    const sel = document.getElementById('sel-lang');
    if (sel) sel.value = pref || 'auto';
}

function applyTheme(theme) {
    const mode = theme || 'system';
    localStorage.setItem('um_theme', mode);
    if (mode === 'system') document.documentElement.removeAttribute('data-theme');
    else document.documentElement.setAttribute('data-theme', mode);
    const sel = document.getElementById('sel-theme');
    if (sel) sel.value = mode;
}

function applyMaterialYou(enabled) {
    localStorage.setItem('um_matyou', enabled ? '1' : '0');
    const sw = document.getElementById('sw-matyou');
    if (sw) sw.checked = !!enabled;
    // Toggle dynamic stylesheet injection priority if desired
    for (const sheet of document.styleSheets) {
        try {
            if (sheet.href && sheet.href.includes('colors.css')) {
                sheet.disabled = !enabled;
            }
        } catch {}
    }
}

// Home view
async function loadHome() {
    const [stRes, rtRes, propRes, devRes, safeRes] = await Promise.all([
        runUm('status --json'),
        exec(`cat ${RUNTIME_FILE} 2>/dev/null`),
        exec(`sed -n 's/^version=//p' ${MOD_BASE}/module.prop 2>/dev/null || sed -n 's/^version=//p' /data/adb/metamodule/module.prop 2>/dev/null`),
        exec('printf "%s\\n%s\\n%s" "$(getprop ro.product.model)" "$(getprop ro.build.version.release)" "$(uname -r)"'),
        exec(`[ -f ${DISABLE_FILE} ] && echo 1 || echo 0`),
    ]);

    let st = {};
    try { st = JSON.parse(stRes.stdout || '{}'); } catch {}
    let rt = {};
    try { rt = JSON.parse(rtRes.stdout || '{}'); } catch {}
    const safeMode = (safeRes.stdout || '').trim() === '1';

    const hero = document.getElementById('hero-card');
    const title = document.getElementById('hero-title');
    const badge = document.getElementById('hero-badge');
    const desc = document.getElementById('hero-desc');
    hero.classList.remove('fallback', 'danger');

    if (safeMode) {
        hero.classList.add('danger');
        setHeroIcon('error');
        title.textContent = t('status_safe_mode');
        badge.textContent = t('badge_safe');
        desc.textContent = t('status_safe_desc');
    } else if (st.vfs_ready) {
        setHeroIcon('check_circle');
        title.textContent = t('status_vfs_active');
        badge.textContent = t('badge_vfs');
        desc.textContent = t('status_vfs_desc');
    } else {
        hero.classList.add('fallback');
        setHeroIcon('error');
        title.textContent = t('status_overlay_fallback');
        badge.textContent = t('badge_ovl');
        desc.textContent = t('status_overlay_desc');
    }

    document.getElementById('val-driver').textContent = st.vfs_ready ? (st.driver_version || 'active') : 'OverlayFS Fallback';
    document.getElementById('val-rules').textContent =
        `${st.rules_count ?? 0} (opaque: ${st.opaque_count ?? 0}, wh: ${st.whiteout_count ?? 0}, link: ${st.symlink_count ?? 0})`;
    document.getElementById('val-hits').textContent =
        `${st.lookup_hits ?? 0} / ${st.open_hits ?? 0} / ${st.selinux_fallbacks ?? 0}`;

    const ovlMounts = Array.isArray(rt.overlay_mounts) ? rt.overlay_mounts : [];
    document.getElementById('val-overlay').textContent =
        ovlMounts.length ? `${ovlMounts.join(', ')} (${st.overlay_module_count ?? 0} mods)` : `${st.overlay_module_count ?? 0} mods`;

    const susfsEl = document.getElementById('val-susfs');
    const hasSusfs = await exec('[ -e /proc/susfs_hide_modules ] && echo 1 || echo 0');
    if ((hasSusfs.stdout || '').trim() !== '1') {
        susfsEl.textContent = t('susfs_unavailable');
    } else {
        susfsEl.textContent = st.susfs_hidden ? t('susfs_hidden') : t('susfs_visible');
    }

    document.getElementById('val-modver').textContent = (propRes.stdout || '').trim() || 'v1.0.0';

    const devLines = (devRes.stdout || '').split('\n');
    document.getElementById('val-model').textContent = devLines[0] || 'Unknown';
    document.getElementById('val-android').textContent = devLines[1] ? `Android ${devLines[1]}` : 'Unknown';
    document.getElementById('val-kernel').textContent = devLines[2] || 'Unknown';
}

// Modules view
let cachedMods = [];

function renderModules() {
    const q = (document.getElementById('mod-search').value || '').toLowerCase();
    const list = document.getElementById('modules-list');
    const filtered = cachedMods.filter((m) =>
        m.realName.toLowerCase().includes(q) || m.modId.toLowerCase().includes(q)
    );
    if (!filtered.length) {
        list.innerHTML = `<div class="empty-state">${t('no_modules')}</div>`;
        return;
    }

    list.replaceChildren();
    for (const m of filtered) {
        const card = document.createElement('div');
        card.className = 'mod-card';

        let pillClass = 'skip';
        let pillText = t('mode_skip');
        if (m.disable) {
            pillText = t('mod_disabled');
        } else if (m.skipMount) {
            pillText = t('mod_skipped');
        } else if (m.effectiveMode === 'vfs') {
            pillClass = 'vfs';
            pillText = t('mode_vfs');
        } else if (m.effectiveMode === 'overlay') {
            pillClass = 'overlay';
            pillText = t('mode_overlay');
        }

        const metaText = m.effectiveMode === 'vfs'
            ? t('mod_files', { count: m.fileCount || 0 })
            : (m.hasInjectable ? t('mod_injectable') : t('mod_no_partitions'));

        card.innerHTML = `
            <div class="mod-top">
                <div>
                    <div class="mod-title"></div>
                    <div class="mod-id"></div>
                </div>
                <span class="pill ${pillClass}">${pillText}</span>
            </div>
            <div class="mod-bottom">
                <span class="mod-meta">${metaText}</span>
                <div class="mod-controls">
                    <select class="mode-select">
                        <option value="auto">${t('mode_auto')}</option>
                        <option value="vfs">${t('mode_vfs')}</option>
                        <option value="overlay">${t('mode_overlay')}</option>
                        <option value="skip">${t('mode_skip')}</option>
                    </select>
                    <button class="tonal-btn">${t('hot_reload')}</button>
                </div>
            </div>
        `;
        card.querySelector('.mod-title').textContent = m.realName || m.modId;
        card.querySelector('.mod-id').textContent = m.modId;

        const sel = card.querySelector('.mode-select');
        sel.value = m.configuredMode || 'auto';
        sel.onchange = async () => {
            await runUm(`module mode ${shellQuote(m.modId)} ${shellQuote(sel.value)}`);
            showToast(t('mode_saved'));
            await loadModules();
        };

        const reloadBtn = card.querySelector('.tonal-btn');
        if (m.disable || m.skipMount || m.effectiveMode === 'overlay' || m.effectiveMode === 'skip') {
            reloadBtn.disabled = true;
        }
        reloadBtn.onclick = async () => {
            reloadBtn.disabled = true;
            reloadBtn.textContent = t('reloading');
            const res = await runUm(`module reload ${shellQuote(m.modId)}`);
            showToast(res.errno === 0 ? t('reloaded_ok') : t('reload_fail'));
            await loadModules();
        };

        list.appendChild(card);
    }
}

async function loadModules() {
    const res = await runUm('module list --json');
    try {
        const data = JSON.parse(res.stdout || '{}');
        cachedMods = Array.isArray(data.mods) ? data.mods : [];
    } catch {
        cachedMods = [];
    }
    renderModules();
}

// Exclusions view
let cachedApps = [];
let excludedUids = new Set();

async function persistExclusions() {
    const payload = Array.from(excludedUids).sort((a, b) => a - b).map((uid) => ({ uid: String(uid) }));
    const json = JSON.stringify(payload);
    await exec(`mkdir -p ${UM_DATA} && printf '%s\n' ${shellQuote(json)} > ${EXCLUSIONS_FILE}`);
}

function renderApps() {
    const q = (document.getElementById('app-search').value || '').toLowerCase();
    const list = document.getElementById('exclusions-list');
    const filtered = cachedApps.filter((a) =>
        a.label.toLowerCase().includes(q) || a.pkg.toLowerCase().includes(q) || String(a.uid).includes(q)
    );
    if (!filtered.length) {
        list.innerHTML = `<div class="empty-state">${t('no_apps')}</div>`;
        return;
    }

    list.replaceChildren();
    for (const app of filtered) {
        const card = document.createElement('div');
        card.className = 'mod-card';
        card.style.padding = '12px 16px';
        card.innerHTML = `
            <div class="setting-item" style="display:flex;align-items:center;gap:12px;">
                <div class="info-data">
                    <div class="mod-title"></div>
                    <div class="mod-id"></div>
                </div>
                <label class="custom-switch">
                    <input type="checkbox">
                    <span class="switch-track"><span class="switch-thumb"></span></span>
                </label>
            </div>
        `;
        card.querySelector('.mod-title').textContent = app.label;
        card.querySelector('.mod-id').textContent = `${app.pkg} (UID ${app.uid})`;
        const sw = card.querySelector('input');
        sw.checked = excludedUids.has(app.uid);
        sw.onchange = async () => {
            if (sw.checked) {
                const r = await runUm(`uid add ${app.uid}`);
                if (r.errno === 0) excludedUids.add(app.uid);
            } else {
                await runUm(`uid del ${app.uid}`);
                excludedUids.delete(app.uid);
            }
            await persistExclusions();
        };
        list.appendChild(card);
    }
}

async function loadExclusions() {
    const [isoRes, uidRes, pmRes] = await Promise.all([
        runUm('uid block_isolated'),
        runUm('uid list'),
        exec('pm list packages -U 2>/dev/null'),
    ]);

    document.getElementById('sw-isolated').checked = (isoRes.stdout || '').trim() === '1';
    excludedUids.clear();
    try {
        const list = JSON.parse(uidRes.stdout || '[]');
        for (const u of list) excludedUids.add(Number(u));
    } catch {}

    const listEl = document.getElementById('exclusions-list');
    if (!cachedApps.length) {
        listEl.innerHTML = `<div class="empty-state">${t('loading_apps')}</div>`;
        const pkgMap = new Map();
        for (const line of (pmRes.stdout || '').split('\n')) {
            const m = line.match(/^package:(\S+)\s+uid:(\d+)/);
            if (m) pkgMap.set(`${m[1]}#${m[2]}`, { pkg: m[1], uid: Number(m[2]), label: m[1] });
        }

        if (typeof ksu !== 'undefined' && ksu.getPackagesInfo) {
            try {
                const pkgs = Array.from(new Set(Array.from(pkgMap.values()).map((x) => x.pkg)));
                const labels = new Map();
                for (let i = 0; i < pkgs.length; i += 200) {
                    const raw = ksu.getPackagesInfo(JSON.stringify(pkgs.slice(i, i + 200)));
                    if (raw) {
                        for (const info of JSON.parse(raw)) {
                            labels.set(info.packageName, info.appLabel || info.packageName);
                        }
                    }
                }
                for (const item of pkgMap.values()) {
                    if (labels.has(item.pkg)) item.label = labels.get(item.pkg);
                }
            } catch {}
        }
        cachedApps = Array.from(pkgMap.values()).sort((a, b) => a.label.localeCompare(b.label));
    }
    renderApps();
}

// Settings view
async function loadSettings() {
    const [stRes, safeRes] = await Promise.all([
        runUm('status --json'),
        exec(`[ -f ${DISABLE_FILE} ] && echo 1 || echo 0`),
    ]);
    let st = {};
    try { st = JSON.parse(stRes.stdout || '{}'); } catch {}
    document.getElementById('sel-global-mode').value = st.default_mode === 'overlay' ? 'overlay' : 'auto';
    document.getElementById('sw-selinux').checked = st.selinux_fallback !== 0;
    document.getElementById('sw-susfs').checked = st.susfs_hide !== 0;
    document.getElementById('sw-safemode').checked = (safeRes.stdout || '').trim() === '1';
}

function setupListeners() {
    document.querySelectorAll('.nav-item').forEach((btn) => {
        btn.onclick = async () => {
            document.querySelectorAll('.nav-item').forEach((b) => b.classList.remove('active'));
            document.querySelectorAll('.view-content').forEach((v) => v.classList.remove('active'));
            btn.classList.add('active');
            const target = btn.dataset.target;
            document.getElementById(target).classList.add('active');
            if (target === 'view-home') await loadHome();
            else if (target === 'view-modules') await loadModules();
            else if (target === 'view-exclusions') await loadExclusions();
            else if (target === 'view-settings') await loadSettings();
        };
    });

    document.getElementById('btn-refresh-home').onclick = loadHome;
    document.getElementById('btn-refresh-mods').onclick = loadModules;
    document.getElementById('mod-search').oninput = renderModules;
    document.getElementById('app-search').oninput = renderApps;

    document.getElementById('sw-isolated').onchange = async (e) => {
        const on = e.target.checked;
        await runUm(`uid block_isolated ${on ? 'on' : 'off'}`);
        await exec(on ? `mkdir -p ${UM_DATA} && touch ${ISOLATED_FILE}` : `rm -f ${ISOLATED_FILE}`);
    };

    document.getElementById('sel-lang').onchange = (e) => applyLanguage(e.target.value);
    document.getElementById('sel-theme').onchange = (e) => applyTheme(e.target.value);
    document.getElementById('sw-matyou').onchange = (e) => applyMaterialYou(e.target.checked);

    document.getElementById('sel-global-mode').onchange = async (e) => {
        await runUm(`config set default_mode ${shellQuote(e.target.value)}`);
        showToast(t('mode_saved'));
    };
    document.getElementById('sw-selinux').onchange = async (e) => {
        await runUm(`selinux ${e.target.checked ? 'on' : 'off'}`);
    };
    document.getElementById('sw-susfs').onchange = async (e) => {
        const v = e.target.checked ? '1' : '0';
        await runUm(`config set susfs_hide ${v}`);
        if (e.target.checked) {
            await exec('[ -e /proc/susfs_hide_modules ] && echo uranmount > /proc/susfs_hide_modules || true');
        }
    };
    document.getElementById('sw-safemode').onchange = async (e) => {
        await exec(e.target.checked ? `mkdir -p ${UM_DATA} && touch ${DISABLE_FILE}` : `rm -f ${DISABLE_FILE}`);
    };

    const modal = document.getElementById('rules-modal');
    const modalBody = document.getElementById('rules-modal-body');
    document.getElementById('btn-view-rules').onclick = async () => {
        const res = await runUm('rule list');
        modalBody.textContent = (res.stdout || '').trim() || t('no_active_rules');
        modal.classList.add('open');
    };
    document.getElementById('btn-close-rules').onclick = () => modal.classList.remove('open');
    modal.onclick = (e) => { if (e.target === modal) modal.classList.remove('open'); };
    document.getElementById('btn-copy-rules').onclick = async () => {
        try {
            await navigator.clipboard.writeText(modalBody.textContent);
            showToast(t('copied'));
        } catch {}
    };

    document.getElementById('btn-rerun-mount').onclick = async (e) => {
        e.target.disabled = true;
        await runUm('mount-all');
        e.target.disabled = false;
        showToast(t('mount_done'));
        await loadHome();
    };
    document.getElementById('btn-clear-rules').onclick = async () => {
        await runUm('rule clear');
        showToast(t('rules_cleared'));
        await loadHome();
    };
}

window.addEventListener('DOMContentLoaded', async () => {
    applyTheme(localStorage.getItem('um_theme') || 'system');
    applyMaterialYou(localStorage.getItem('um_matyou') !== '0');
    await applyLanguage(localStorage.getItem('um_lang_pref') || 'auto');
    setupListeners();
    await loadHome();
});
