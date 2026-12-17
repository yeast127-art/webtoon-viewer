/* =========================================================
   웹툰 720 영구 링크 뷰어 & 업로더 (app.js)
   - 가로 720px 여백 0px 밀착 뷰어 (다크/라이트 전환, 자동 숨김 헤더)
   - 관리자 PIN 잠금 + 회차별 열람 PIN (AES-256-GCM 이미지 암호화)
   - 다중 드래그 앤 드롭, 자연 숫자 정렬, 720px 고화질 리사이즈 & 장문 자동 분할
   - GitHub Pages 즉시 열람 폴백 (raw.githubusercontent.com 무지연 연동)
   ========================================================= */

(() => {
  'use strict';

  const DEFAULT_CFG = {
    owner: 'yeast127-art',
    repo: 'webtoon-viewer',
    branch: 'main'
  };

  const PUBLIC_BASE_URL = `https://${DEFAULT_CFG.owner}.github.io/${DEFAULT_CFG.repo}/`;
  const RAW_BASE_URL = `https://raw.githubusercontent.com/${DEFAULT_CFG.owner}/${DEFAULT_CFG.repo}/${DEFAULT_CFG.branch}/`;

  const LS_THEME_KEY = 'wt720_reader_theme';
  const LS_TOKEN_ENC_KEY = 'wt720_gh_token_enc_v1';
  const SS_ADMIN_PIN_KEY = 'wt720_admin_pin_session';

  const naturalCollator = new Intl.Collator('ko', { numeric: true, sensitivity: 'base' });

  // 전역 상태
  let siteConfig = { ...DEFAULT_CFG };
  let currentAdminPin = '';
  let sessionGhToken = '';
  let localBridgeActive = false;
  let localBridgeUser = '';

  let cutQueue = []; // [{ id, file, name, width, height, size, thumbUrl }]
  let dragSrcIndex = null;
  let publishedEpisodes = [];
  const recentPublishedMap = new Map(); // slug -> ep entry
  const recentDeletedSet = new Set();   // slug

  // =========================================================
  // 유틸리티 & 토스트
  // =========================================================
  const $ = (id) => document.getElementById(id);

  let toastTimer = null;
  function showToast(msg, duration = 2600) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      el.hidden = true;
    }, duration);
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatDate(iso) {
    try {
      const d = new Date(iso);
      return `${d.getFullYear()}.${String(d.getMonth() + 1).padStart(2, '0')}.${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    } catch {
      return iso || '';
    }
  }

  function generateSlug() {
    const now = new Date();
    const ymd = `${String(now.getFullYear()).slice(2)}${String(now.getMonth() + 1).padStart(2, '0')}${String(now.getDate()).padStart(2, '0')}`;
    const rand = Math.random().toString(36).slice(2, 6);
    return `ep-${ymd}-${rand}`;
  }

  function sanitizeSlug(raw) {
    return (raw || '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-_]/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-|-$/g, '');
  }

  function buildPermanentEpisodeUrl(slug) {
    return `${PUBLIC_BASE_URL}?ep=${encodeURIComponent(slug)}`;
  }

  async function copyText(text, okMsg = '링크가 클립보드에 복사되었습니다!') {
    try {
      await navigator.clipboard.writeText(text);
      showToast(okMsg);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      showToast(okMsg);
    }
  }

  // =========================================================
  // 바이너리 / Base64 / Web Crypto (PBKDF2 + AES-256-GCM)
  // =========================================================
  function hexToBytes(hex) {
    const clean = hex.replace(/[^0-9a-fA-F]/g, '');
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function bytesToBase64(bytes) {
    const chunkSize = 0x2000;
    const chunks = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
      chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize)));
    }
    return btoa(chunks.join(''));
  }

  function base64ToBytes(b64) {
    const bin = atob(b64.replace(/\s+/g, ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function utf8ToBase64(str) {
    return bytesToBase64(new TextEncoder().encode(str));
  }

  async function derivePinHashHex(pin, saltHex, iterations = 210000) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: hexToBytes(saltHex),
        iterations,
        hash: 'SHA-256'
      },
      keyMaterial,
      256
    );
    return bytesToHex(new Uint8Array(bits));
  }

  async function deriveAesKeyFromPin(pin, saltBytes, iterations = 150000) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function aesEncryptBytes(aesKey, plainBytes) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plainBytes);
    const cipherBytes = new Uint8Array(cipherBuf);
    const combined = new Uint8Array(12 + cipherBytes.length);
    combined.set(iv, 0);
    combined.set(cipherBytes, 12);
    return combined;
  }

  async function aesDecryptBytes(aesKey, combinedBytes) {
    if (combinedBytes.length < 13) throw new Error('Invalid encrypted payload');
    const iv = combinedBytes.subarray(0, 12);
    const cipher = combinedBytes.subarray(12);
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipher);
    return new Uint8Array(plainBuf);
  }

  // 브라우저 로컬 토큰 PIN 암호화 저장/복구
  async function saveEncryptedTokenToLocal(token, adminPin) {
    if (!token) {
      localStorage.removeItem(LS_TOKEN_ENC_KEY);
      return;
    }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveAesKeyFromPin(adminPin, salt, 120000);
    const encrypted = await aesEncryptBytes(key, new TextEncoder().encode(token));
    localStorage.setItem(
      LS_TOKEN_ENC_KEY,
      JSON.stringify({
        salt: bytesToHex(salt),
        data: bytesToBase64(encrypted)
      })
    );
  }

  async function loadEncryptedTokenFromLocal(adminPin) {
    const raw = localStorage.getItem(LS_TOKEN_ENC_KEY);
    if (!raw) return '';
    try {
      const parsed = JSON.parse(raw);
      const key = await deriveAesKeyFromPin(adminPin, hexToBytes(parsed.salt), 120000);
      const dec = await aesDecryptBytes(key, base64ToBytes(parsed.data));
      return new TextDecoder().decode(dec);
    } catch {
      return '';
    }
  }

  // =========================================================
  // 설정(config.json) 로드 (캐시 우회 + Raw 폴백)
  // =========================================================
  async function loadSiteConfig() {
    const bust = `t=${Date.now()}`;
    const urls = [
      `${RAW_BASE_URL}config.json?${bust}`,
      `./config.json?${bust}`
    ];
    for (const u of urls) {
      try {
        const res = await fetch(u, { cache: 'no-store' });
        if (res.ok) {
          const data = await res.json();
          siteConfig = { ...DEFAULT_CFG, ...data };
          return siteConfig;
        }
      } catch {
        // continue fallback
      }
    }
    return siteConfig;
  }

  // =========================================================
  // PIN 키패드 공통 바인딩
  // =========================================================
  function bindPinKeypads() {
    document.querySelectorAll('.pin-keypad').forEach((pad) => {
      const targetId = pad.dataset.target;
      const input = $(targetId);
      if (!input) return;

      pad.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-key]');
        if (!btn) return;
        const k = btn.dataset.key;
        if (k === 'clear') {
          input.value = '';
        } else if (k === 'back') {
          input.value = input.value.slice(0, -1);
        } else if (input.value.length < (input.maxLength || 12)) {
          input.value += k;
        }
        input.focus();
      });
    });
  }

  function shakeCard(cardId, errId, msg) {
    const card = $(cardId);
    const err = $(errId);
    if (err) {
      err.textContent = msg;
      err.hidden = false;
    }
    if (card) {
      card.classList.remove('shake');
      void card.offsetWidth;
      card.classList.add('shake');
    }
  }

  // =========================================================
  // 1. 열람 전용 뷰어 모드 (?ep=...)
  // =========================================================
  function applyReaderTheme(theme) {
    const next = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem(LS_THEME_KEY, next);
    const lbl = $('reader-theme-label');
    if (lbl) {
      lbl.textContent = next === 'dark' ? '☀️ 라이트' : '🌙 다크';
    }
  }

  async function fetchWithRawFallback(relPath, asArrayBuffer = false) {
    const bust = `t=${Date.now()}`;
    const candidates = [
      `./${relPath}?${bust}`,
      `${RAW_BASE_URL}${relPath}?${bust}`
    ];
    let lastErr = null;
    for (const url of candidates) {
      try {
        const res = await fetch(url, { cache: 'no-store' });
        if (res.ok) {
          return {
            sourceUrl: url,
            isRaw: url.startsWith(RAW_BASE_URL),
            data: asArrayBuffer ? await res.arrayBuffer() : await res.json()
          };
        }
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error('회차 데이터를 찾을 수 없습니다.');
  }

  async function initReaderMode(epSlug) {
    document.body.dataset.mode = 'reader';
    $('studio-root').hidden = true;
    $('reader-root').hidden = false;
    $('scroll-progress').hidden = false;

    const savedTheme = localStorage.getItem(LS_THEME_KEY) || 'dark';
    applyReaderTheme(savedTheme);

    $('btn-reader-theme').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme');
      applyReaderTheme(cur === 'dark' ? 'light' : 'dark');
    });

    const shareUrl = buildPermanentEpisodeUrl(epSlug);
    $('btn-reader-share').addEventListener('click', () => copyText(shareUrl));
    $('btn-footer-share').addEventListener('click', () => copyText(shareUrl));
    $('btn-scroll-top').addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));
    $('fab-top').addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));

    // 스크롤 시 헤더 자동 숨김 & 진행률 업데이트
    let lastScrollY = window.scrollY;
    window.addEventListener('scroll', () => {
      const y = window.scrollY;
      const docH = document.documentElement.scrollHeight - window.innerHeight;
      const pct = docH > 0 ? Math.min(100, Math.max(0, (y / docH) * 100)) : 0;
      $('scroll-progress-bar').style.width = `${pct}%`;

      $('fab-top').hidden = y < 600;

      if (y > 120 && y > lastScrollY + 8) {
        $('reader-header').classList.add('is-hidden');
      } else if (y < lastScrollY - 8 || y <= 60) {
        $('reader-header').classList.remove('is-hidden');
      }
      lastScrollY = y;
    }, { passive: true });

    // 원고 클릭 시 상단 바 토글
    $('webtoon-stage').addEventListener('click', () => {
      $('reader-header').classList.toggle('is-hidden');
    });

    try {
      const { data: meta, isRaw } = await fetchWithRawFallback(`episodes/${epSlug}/meta.json`, false);

      document.title = meta.series ? `${meta.title} - ${meta.series}` : meta.title;
      if (meta.series) {
        $('reader-series').textContent = meta.series;
        $('reader-series').hidden = false;
      }
      $('reader-title').textContent = meta.title;
      $('reader-footer-title').textContent = meta.series ? `[${meta.series}] ${meta.title}` : meta.title;
      $('reader-footer-meta').textContent = `총 ${meta.cuts.length}컷 · ${formatDate(meta.createdAt)}`;

      const baseDir = isRaw
        ? `${RAW_BASE_URL}episodes/${encodeURIComponent(epSlug)}/`
        : `./episodes/${encodeURIComponent(epSlug)}/`;

      if (meta.pinProtected) {
        // 세션에 저장된 열람 PIN이 있으면 자동 해제 시도
        const cachedPin = sessionStorage.getItem(`wt720_ep_pin_${epSlug}`);
        if (cachedPin) {
          const ok = await tryUnlockAndRenderProtectedEpisode(epSlug, meta, baseDir, cachedPin, true);
          if (ok) return;
        }

        $('reader-status').hidden = true;
        $('reader-pin-ep-title').textContent = meta.title || 'PIN 보호 웹툰';
        $('reader-pin-gate').hidden = false;
        $('reader-pin-input').focus();

        $('reader-pin-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          const pin = $('reader-pin-input').value.trim();
          if (!pin) return;
          $('btn-reader-pin-submit').disabled = true;
          $('btn-reader-pin-submit').textContent = '복호화 확인 중...';
          $('reader-pin-error').hidden = true;

          const unlocked = await tryUnlockAndRenderProtectedEpisode(epSlug, meta, baseDir, pin, false);
          $('btn-reader-pin-submit').disabled = false;
          $('btn-reader-pin-submit').textContent = '열람하기';

          if (!unlocked) {
            shakeCard('reader-pin-card', 'reader-pin-error', 'PIN 번호가 일치하지 않습니다.');
            $('reader-pin-input').select();
          }
        });
      } else {
        renderPublicCuts(meta, baseDir);
      }
    } catch (err) {
      $('reader-status').innerHTML = `
        <div style="font-size:34px;">⚠️</div>
        <p style="color:#f87171;font-weight:700;margin:0;">웹툰을 찾을 수 없습니다</p>
        <p style="margin:0;max-width:360px;line-height:1.5;">주소가 잘못되었거나 삭제된 회차입니다. 방금 업로드한 경우 5~10초 후 새로고침해 주세요.</p>
      `;
    }
  }

  function renderPublicCuts(meta, baseDir) {
    const stage = $('webtoon-stage');
    stage.innerHTML = '';

    meta.cuts.forEach((cut, idx) => {
      const img = document.createElement('img');
      img.className = 'cut-img';
      img.alt = `${meta.title} - ${idx + 1}컷`;
      img.loading = idx < 3 ? 'eager' : 'lazy';
      img.decoding = 'async';
      if (cut.width && cut.height) {
        img.width = cut.width;
        img.height = cut.height;
      }
      img.src = `${baseDir}${cut.file}`;
      img.onerror = () => {
        // Pages 배포 직후 이미지 개별 폴백
        const rawFallback = `${RAW_BASE_URL}episodes/${encodeURIComponent(meta.slug)}/${cut.file}`;
        if (img.src !== rawFallback) {
          img.src = rawFallback;
        }
      };
      stage.appendChild(img);
    });

    $('reader-status').hidden = true;
    $('reader-footer').hidden = false;
  }

  async function tryUnlockAndRenderProtectedEpisode(epSlug, meta, baseDir, pin, silent) {
    try {
      const saltBytes = hexToBytes(meta.pinSalt);
      const aesKey = await deriveAesKeyFromPin(pin, saltBytes, meta.pinIterations || 150000);

      // 먼저 가벼운 pinCheck 토큰으로 즉시 검증
      const checkBytes = base64ToBytes(meta.pinCheck);
      const checkPlain = new TextDecoder().decode(await aesDecryptBytes(aesKey, checkBytes));
      if (checkPlain !== 'WT720_OK') return false;

      sessionStorage.setItem(`wt720_ep_pin_${epSlug}`, pin);
      $('reader-pin-gate').hidden = true;
      $('reader-status').hidden = false;
      $('reader-status-text').textContent = `암호화된 원고 복호화 중... (0/${meta.cuts.length})`;

      const stage = $('webtoon-stage');
      stage.innerHTML = '';

      // 병렬 다운로드 & 순서 보장 복호화
      const urls = new Array(meta.cuts.length);
      let doneCount = 0;
      const concurrency = 4;
      let cursor = 0;

      async function worker() {
        while (cursor < meta.cuts.length) {
          const i = cursor++;
          const cut = meta.cuts[i];
          let buf = null;
          const primaryUrl = `${baseDir}${cut.file}`;
          const fallbackUrl = `${RAW_BASE_URL}episodes/${encodeURIComponent(epSlug)}/${cut.file}`;

          let res = await fetch(primaryUrl);
          if (!res.ok && primaryUrl !== fallbackUrl) {
            res = await fetch(fallbackUrl);
          }
          if (!res.ok) throw new Error(`컷 로드 실패: ${cut.file}`);
          buf = await res.arrayBuffer();

          const decBytes = await aesDecryptBytes(aesKey, new Uint8Array(buf));
          const blob = new Blob([decBytes], { type: cut.mime || 'image/webp' });
          urls[i] = URL.createObjectURL(blob);

          doneCount++;
          $('reader-status-text').textContent = `암호화된 원고 복호화 중... (${doneCount}/${meta.cuts.length})`;
        }
      }

      await Promise.all(Array.from({ length: Math.min(concurrency, meta.cuts.length) }, () => worker()));

      meta.cuts.forEach((cut, idx) => {
        const img = document.createElement('img');
        img.className = 'cut-img';
        img.alt = `${meta.title} - ${idx + 1}컷`;
        if (cut.width && cut.height) {
          img.width = cut.width;
          img.height = cut.height;
        }
        img.src = urls[idx];
        stage.appendChild(img);
      });

      $('reader-status').hidden = true;
      $('reader-footer').hidden = false;
      return true;
    } catch {
      if (silent) sessionStorage.removeItem(`wt720_ep_pin_${epSlug}`);
      return false;
    }
  }

  // =========================================================
  // 2. 관리자 업로드 & 회차 관리 스튜디오
  // =========================================================
  async function checkLocalGhBridge() {
    if (location.hostname !== 'localhost' && location.hostname !== '127.0.0.1') {
      return false;
    }
    try {
      const res = await fetch('/api/local-gh-status', { cache: 'no-store' });
      if (res.ok) {
        const info = await res.json();
        if (info.ok) {
          localBridgeActive = true;
          localBridgeUser = info.user || siteConfig.owner;
          return true;
        }
      }
    } catch {
      // ignore
    }
    return false;
  }

  function updateAuthChip() {
    const dot = $('auth-dot');
    const lbl = $('auth-label');
    if (localBridgeActive) {
      dot.classList.add('ok');
      lbl.textContent = `PC GitHub 자동 연결됨 (${localBridgeUser})`;
    } else if (sessionGhToken) {
      dot.classList.add('ok');
      lbl.textContent = 'GitHub 업로드 연결됨';
    } else {
      dot.classList.remove('ok');
      lbl.textContent = '🔑 GitHub 업로드 토큰 설정 필요';
    }
  }

  async function ghApiRequest(path, method = 'GET', bodyObj = null) {
    const finalPath = method === 'GET'
      ? `${path}${path.includes('?') ? '&' : '?'}_ts=${Date.now()}`
      : path;

    if (localBridgeActive) {
      const res = await fetch('/api/gh-proxy', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: finalPath, method, body: bodyObj })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.message || data.error || `GitHub API 오류 (${res.status})`);
      }
      return data;
    }

    if (!sessionGhToken) {
      $('token-modal').hidden = false;
      throw new Error('먼저 상단 [GitHub 업로드 토큰 설정]에서 토큰을 1회 등록해 주세요.');
    }

    const url = finalPath.startsWith('http') ? finalPath : `https://api.github.com${finalPath}`;
    const res = await fetch(url, {
      method,
      cache: 'no-store',
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${sessionGhToken}`,
        ...(bodyObj ? { 'Content-Type': 'application/json' } : {})
      },
      body: bodyObj ? JSON.stringify(bodyObj) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.message || `GitHub API 오류 (${res.status})`);
    }
    return data;
  }

  async function verifyAdminPin(pin) {
    await loadSiteConfig();
    if (!siteConfig.adminPinSalt || !siteConfig.adminPinHash) return false;
    const computed = await derivePinHashHex(pin, siteConfig.adminPinSalt, siteConfig.adminPinIterations || 210000);
    return computed === siteConfig.adminPinHash;
  }

  async function initStudioMode() {
    document.body.dataset.mode = 'studio';
    $('reader-root').hidden = true;
    $('studio-root').hidden = false;

    await loadSiteConfig();
    await checkLocalGhBridge();

    // 현재 탭 세션에 이미 인증된 관리자 PIN이 있으면 자동 언락
    const savedSessionPin = sessionStorage.getItem(SS_ADMIN_PIN_KEY);
    if (savedSessionPin && (await verifyAdminPin(savedSessionPin))) {
      await unlockStudio(savedSessionPin);
    } else {
      $('studio-pin-input').focus();
    }

    $('studio-pin-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pin = $('studio-pin-input').value.trim();
      if (!pin) return;

      $('btn-studio-pin-submit').disabled = true;
      $('btn-studio-pin-submit').textContent = '확인 중...';
      $('studio-pin-error').hidden = true;

      const ok = await verifyAdminPin(pin);
      $('btn-studio-pin-submit').disabled = false;
      $('btn-studio-pin-submit').textContent = '스튜디오 열기';

      if (ok) {
        await unlockStudio(pin);
      } else {
        shakeCard('studio-pin-card', 'studio-pin-error', '관리자 PIN 번호가 일치하지 않습니다.');
        $('studio-pin-input').select();
      }
    });
  }

  let studioInitialized = false;
  async function unlockStudio(pin) {
    currentAdminPin = pin;
    sessionStorage.setItem(SS_ADMIN_PIN_KEY, pin);
    sessionGhToken = await loadEncryptedTokenFromLocal(pin);

    $('studio-pin-gate').hidden = true;
    $('studio-app').hidden = false;
    updateAuthChip();

    if (!studioInitialized) {
      studioInitialized = true;
      bindStudioEvents();
    }
    refreshSlugPreview();
    await loadEpisodeList();
  }

  function refreshSlugPreview() {
    const slugInput = $('input-slug');
    if (!slugInput.value.trim()) {
      slugInput.value = generateSlug();
    }
    const clean = sanitizeSlug(slugInput.value) || 'ep-01';
    $('slug-preview').textContent = `영구 공유 주소: ${buildPermanentEpisodeUrl(clean)}`;
  }

  function bindStudioEvents() {
    // 탭 전환
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        const target = btn.dataset.tab;
        $('tab-upload').hidden = target !== 'upload';
        $('tab-manage').hidden = target !== 'manage';
        if (target === 'manage') loadEpisodeList();
      });
    });

    // 연결 상태 / 토큰 모달
    $('btn-auth-status').addEventListener('click', () => {
      if (localBridgeActive) {
        showToast(`현재 PC의 GitHub CLI(${localBridgeUser})로 자동 연결되어 있습니다.`);
        return;
      }
      $('input-gh-token').value = sessionGhToken || '';
      $('token-modal-msg').hidden = true;
      $('token-modal').hidden = false;
    });

    $('btn-close-token').addEventListener('click', () => {
      $('token-modal').hidden = true;
    });

    $('btn-clear-token').addEventListener('click', async () => {
      sessionGhToken = '';
      await saveEncryptedTokenToLocal('', currentAdminPin);
      updateAuthChip();
      $('input-gh-token').value = '';
      showToast('브라우저에 저장된 토큰을 삭제했습니다.');
    });

    $('btn-save-token').addEventListener('click', async () => {
      const val = $('input-gh-token').value.trim();
      if (!val) {
        $('token-modal-msg').textContent = '토큰을 입력해 주세요.';
        $('token-modal-msg').hidden = false;
        return;
      }
      $('btn-save-token').disabled = true;
      $('btn-save-token').textContent = '검증 중...';
      try {
        const res = await fetch(`https://api.github.com/repos/${siteConfig.owner}/${siteConfig.repo}`, {
          headers: {
            Accept: 'application/vnd.github+json',
            Authorization: `Bearer ${val}`
          }
        });
        if (!res.ok) throw new Error('저장소 접근 권한을 확인할 수 없습니다. repo 권한이 체크된 토큰인지 확인해 주세요.');
        const repoData = await res.json();
        if (!repoData.permissions || !repoData.permissions.push) {
          throw new Error('해당 토큰에 쓰기(push/repo) 권한이 없습니다.');
        }

        sessionGhToken = val;
        await saveEncryptedTokenToLocal(val, currentAdminPin);
        updateAuthChip();
        $('token-modal').hidden = true;
        showToast('GitHub 업로드 연결이 완료되었습니다!');
      } catch (err) {
        $('token-modal-msg').textContent = err.message;
        $('token-modal-msg').hidden = false;
      } finally {
        $('btn-save-token').disabled = false;
        $('btn-save-token').textContent = '연결 및 저장';
      }
    });

    // 관리자 PIN 변경 모달
    $('btn-open-pin-change').addEventListener('click', () => {
      $('input-new-admin-pin').value = '';
      $('input-new-admin-pin2').value = '';
      $('pin-change-msg').hidden = true;
      $('pin-change-modal').hidden = false;
    });

    $('btn-close-pin-change').addEventListener('click', () => {
      $('pin-change-modal').hidden = true;
    });

    $('btn-save-pin-change').addEventListener('click', handleAdminPinChange);

    // 슬러그 미리보기
    $('input-slug').addEventListener('input', () => {
      const clean = sanitizeSlug($('input-slug').value) || 'ep-01';
      $('slug-preview').textContent = `영구 공유 주소: ${buildPermanentEpisodeUrl(clean)}`;
    });
    $('btn-regen-slug').addEventListener('click', () => {
      $('input-slug').value = generateSlug();
      refreshSlugPreview();
    });

    // 드롭존 & 파일 입력
    const dz = $('dropzone');
    const fi = $('file-input');

    dz.addEventListener('click', () => fi.click());
    dz.addEventListener('dragover', (e) => {
      e.preventDefault();
      dz.classList.add('dragover');
    });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
    dz.addEventListener('drop', async (e) => {
      e.preventDefault();
      dz.classList.remove('dragover');
      if (e.dataTransfer?.files?.length) {
        await addFilesToQueue(Array.from(e.dataTransfer.files));
      }
    });

    fi.addEventListener('change', async () => {
      if (fi.files?.length) {
        await addFilesToQueue(Array.from(fi.files));
        fi.value = '';
      }
    });

    // 정렬 / 비우기 / 미리보기
    $('btn-sort-asc').addEventListener('click', () => {
      cutQueue.sort((a, b) => naturalCollator.compare(a.name, b.name));
      renderCutQueue();
      showToast('파일명 숫자 순서(1→N)로 정렬했습니다.');
    });

    $('btn-sort-desc').addEventListener('click', () => {
      cutQueue.sort((a, b) => naturalCollator.compare(b.name, a.name));
      renderCutQueue();
      showToast('역순으로 정렬했습니다.');
    });

    $('btn-clear-cuts').addEventListener('click', () => {
      cutQueue.forEach((c) => URL.revokeObjectURL(c.thumbUrl));
      cutQueue = [];
      renderCutQueue();
    });

    $('btn-preview-720').addEventListener('click', openPreviewModal);
    $('btn-close-preview').addEventListener('click', () => {
      $('preview-modal').hidden = true;
    });
    $('btn-preview-theme').addEventListener('click', () => {
      const area = $('preview-scroll-area');
      const next = area.dataset.theme === 'dark' ? 'light' : 'dark';
      area.dataset.theme = next;
      $('btn-preview-theme').textContent = next === 'dark' ? '☀️ 라이트 배경' : '🌙 다크 배경';
    });

    // 업로드 발행
    $('btn-publish').addEventListener('click', publishEpisode);

    // 결과 링크 복사
    $('btn-copy-result-url').addEventListener('click', () => {
      copyText($('result-share-url').value, '영구 공유 링크가 복사되었습니다!');
    });

    // 회차 목록 새로고침
    $('btn-refresh-episodes').addEventListener('click', loadEpisodeList);
  }

  // =========================================================
  // 관리자 PIN 변경 (온라인 config.json PBKDF2 해시 즉시 커밋)
  // =========================================================
  async function handleAdminPinChange() {
    const p1 = $('input-new-admin-pin').value.trim();
    const p2 = $('input-new-admin-pin2').value.trim();
    const msgEl = $('pin-change-msg');

    if (!/^\d{4,12}$/.test(p1)) {
      msgEl.textContent = '관리자 PIN은 숫자 4~12자리로 입력해 주세요.';
      msgEl.hidden = false;
      return;
    }
    if (p1 !== p2) {
      msgEl.textContent = '입력한 두 PIN 번호가 일치하지 않습니다.';
      msgEl.hidden = false;
      return;
    }

    $('btn-save-pin-change').disabled = true;
    $('btn-save-pin-change').textContent = '저장소 반영 중...';
    msgEl.hidden = true;

    try {
      const newSalt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
      const iterations = 210000;
      const newHash = await derivePinHashHex(p1, newSalt, iterations);

      const newCfg = {
        ...siteConfig,
        adminPinSalt: newSalt,
        adminPinIterations: iterations,
        adminPinHash: newHash
      };

      const cfgFile = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/contents/config.json`);
      await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/contents/config.json`, 'PUT', {
        message: 'chore: update admin PIN security hash',
        content: utf8ToBase64(JSON.stringify(newCfg, null, 2)),
        sha: cfgFile.sha,
        branch: siteConfig.branch
      });

      siteConfig = newCfg;
      currentAdminPin = p1;
      sessionStorage.setItem(SS_ADMIN_PIN_KEY, p1);
      if (sessionGhToken) {
        await saveEncryptedTokenToLocal(sessionGhToken, p1);
      }

      $('pin-change-modal').hidden = true;
      showToast('관리자 PIN 번호가 안전하게 변경되었습니다!');
    } catch (err) {
      msgEl.textContent = err.message;
      msgEl.hidden = false;
    } finally {
      $('btn-save-pin-change').disabled = false;
      $('btn-save-pin-change').textContent = 'PIN 변경 적용';
    }
  }

  // =========================================================
  // 이미지 파일 큐 & 드래그 순서 변경
  // =========================================================
  function readImageDimensions(url) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve({ width: img.naturalWidth, height: img.naturalHeight, img });
      img.onerror = () => reject(new Error('이미지 디코딩 실패'));
      img.src = url;
    });
  }

  async function addFilesToQueue(files) {
    const imgFiles = files.filter((f) => f.type.startsWith('image/') || /\.(png|jpe?g|webp|gif)$/i.test(f.name));
    if (!imgFiles.length) {
      showToast('이미지 파일(PNG, JPG, WEBP)을 선택해 주세요.');
      return;
    }

    // 새로 추가된 묶음은 자연 숫자 순서로 자동 정렬
    imgFiles.sort((a, b) => naturalCollator.compare(a.name, b.name));

    for (const file of imgFiles) {
      const thumbUrl = URL.createObjectURL(file);
      try {
        const { width, height } = await readImageDimensions(thumbUrl);
        cutQueue.push({
          id: `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
          file,
          name: file.name,
          width,
          height,
          size: file.size,
          thumbUrl
        });
      } catch {
        URL.revokeObjectURL(thumbUrl);
      }
    }

    renderCutQueue();
  }

  function renderCutQueue() {
    const list = $('cut-list');
    list.innerHTML = '';

    const hasItems = cutQueue.length > 0;
    $('btn-sort-asc').disabled = !hasItems;
    $('btn-sort-desc').disabled = !hasItems;
    $('btn-preview-720').disabled = !hasItems;
    $('btn-clear-cuts').disabled = !hasItems;
    $('btn-publish').disabled = !hasItems;

    const totalSize = cutQueue.reduce((acc, c) => acc + c.size, 0);
    $('cut-summary').textContent = hasItems ? `(${cutQueue.length}개 파일 · 원본 합계 ${formatBytes(totalSize)})` : '';

    cutQueue.forEach((item, index) => {
      const li = document.createElement('li');
      li.className = 'cut-item';
      li.draggable = true;
      li.dataset.index = String(index);

      const resizeMode = $('select-resize-mode').value;
      let targetW = item.width;
      if (resizeMode === 'downscale720' && item.width > 720) targetW = 720;
      else if (resizeMode === 'exact720') targetW = 720;
      const targetH = Math.round((item.height * targetW) / item.width);
      const dimNote = targetW !== item.width
        ? `${item.width}×${item.height} → 720×${targetH}px`
        : `${item.width}×${item.height}px`;

      li.innerHTML = `
        <span class="cut-num">#${String(index + 1).padStart(2, '0')}</span>
        <img class="cut-thumb" src="${item.thumbUrl}" alt="" />
        <div class="cut-meta">
          <div class="cut-name">${escapeHtml(item.name)}</div>
          <div class="cut-dim">${dimNote} · ${formatBytes(item.size)}</div>
        </div>
        <div class="cut-controls">
          <button type="button" class="icon-btn" data-act="up" title="위로">▲</button>
          <button type="button" class="icon-btn" data-act="down" title="아래로">▼</button>
          <button type="button" class="icon-btn del" data-act="del" title="제거">✕</button>
        </div>
      `;

      li.addEventListener('dragstart', () => {
        dragSrcIndex = index;
        li.classList.add('dragging');
      });
      li.addEventListener('dragend', () => {
        li.classList.remove('dragging');
        dragSrcIndex = null;
      });
      li.addEventListener('dragover', (e) => e.preventDefault());
      li.addEventListener('drop', (e) => {
        e.preventDefault();
        if (dragSrcIndex === null || dragSrcIndex === index) return;
        const [moved] = cutQueue.splice(dragSrcIndex, 1);
        cutQueue.splice(index, 0, moved);
        renderCutQueue();
      });

      li.querySelector('[data-act="up"]').addEventListener('click', () => {
        if (index === 0) return;
        [cutQueue[index - 1], cutQueue[index]] = [cutQueue[index], cutQueue[index - 1]];
        renderCutQueue();
      });
      li.querySelector('[data-act="down"]').addEventListener('click', () => {
        if (index === cutQueue.length - 1) return;
        [cutQueue[index + 1], cutQueue[index]] = [cutQueue[index], cutQueue[index + 1]];
        renderCutQueue();
      });
      li.querySelector('[data-act="del"]').addEventListener('click', () => {
        URL.revokeObjectURL(item.thumbUrl);
        cutQueue.splice(index, 1);
        renderCutQueue();
      });

      list.appendChild(li);
    });
  }

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;'
    }[ch]));
  }

  function openPreviewModal() {
    const stage = $('preview-stage');
    stage.innerHTML = '';
    cutQueue.forEach((item, idx) => {
      const img = document.createElement('img');
      img.className = 'cut-img';
      img.src = item.thumbUrl;
      img.alt = `${idx + 1}컷 미리보기`;
      stage.appendChild(img);
    });
    $('preview-modal').hidden = false;
  }

  // =========================================================
  // 고화질 가로 720px 리사이즈 & 장문 원고(4000px+) 무여백 분할기
  // =========================================================
  function canvasToBytes(canvas, mime, quality = 0.92) {
    return new Promise((resolve, reject) => {
      canvas.toBlob(
        async (blob) => {
          if (!blob) return reject(new Error('이미지 인코딩 실패'));
          const buf = await blob.arrayBuffer();
          resolve({ bytes: new Uint8Array(buf), mime: blob.type });
        },
        mime,
        quality
      );
    });
  }

  function extFromMime(mime, fallbackName = '') {
    if (mime === 'image/webp') return 'webp';
    if (mime === 'image/jpeg') return 'jpg';
    if (mime === 'image/png') return 'png';
    if (mime === 'image/gif') return 'gif';
    const m = fallbackName.match(/\.([a-zA-Z0-9]+)$/);
    return m ? m[1].toLowerCase() : 'png';
  }

  async function processSingleItemToSlices(item, resizeMode, outMime, autoSlice) {
    const MAX_SLICE_H = 4000;
    let targetW = item.width;
    if (resizeMode === 'downscale720' && item.width > 720) targetW = 720;
    else if (resizeMode === 'exact720') targetW = 720;

    const scale = targetW / item.width;
    const targetH = Math.max(1, Math.round(item.height * scale));
    const needsResize = targetW !== item.width;
    const needsSlice = autoSlice && targetH > MAX_SLICE_H;

    // 원본 그대로 무손실 유지 가능한 경우
    if (!needsResize && !needsSlice) {
      const buf = await item.file.arrayBuffer();
      const mime = item.file.type || 'image/png';
      return [
        {
          bytes: new Uint8Array(buf),
          mime,
          ext: extFromMime(mime, item.name),
          width: item.width,
          height: item.height
        }
      ];
    }

    const { img } = await readImageDimensions(item.thumbUrl);
    const sliceHeights = [];
    if (needsSlice) {
      let rem = targetH;
      while (rem > 0) {
        const h = Math.min(MAX_SLICE_H, rem);
        sliceHeights.push(h);
        rem -= h;
      }
    } else {
      sliceHeights.push(targetH);
    }

    const results = [];
    let destYCursor = 0;

    for (const sliceH of sliceHeights) {
      const srcYStart = (destYCursor / targetH) * item.height;
      const srcYEnd = ((destYCursor + sliceH) / targetH) * item.height;
      const srcH = srcYEnd - srcYStart;

      // 다단계 50% 스텝다운으로 펜선 깨짐(모아레) 방지
      let curCanvas = document.createElement('canvas');
      let curW = item.width;
      let curH = Math.max(1, Math.round(srcH));

      if (curW > targetW * 2) {
        curW = Math.round(curW * 0.5);
        curH = Math.max(1, Math.round(curH * 0.5));
        curCanvas.width = curW;
        curCanvas.height = curH;
        const cctx = curCanvas.getContext('2d');
        cctx.imageSmoothingEnabled = true;
        cctx.imageSmoothingQuality = 'high';
        cctx.drawImage(img, 0, srcYStart, item.width, srcH, 0, 0, curW, curH);

        while (curW > targetW * 2) {
          const nextW = Math.round(curW * 0.5);
          const nextH = Math.max(1, Math.round(curH * 0.5));
          const nextCanvas = document.createElement('canvas');
          nextCanvas.width = nextW;
          nextCanvas.height = nextH;
          const nctx = nextCanvas.getContext('2d');
          nctx.imageSmoothingEnabled = true;
          nctx.imageSmoothingQuality = 'high';
          nctx.drawImage(curCanvas, 0, 0, curW, curH, 0, 0, nextW, nextH);
          curCanvas = nextCanvas;
          curW = nextW;
          curH = nextH;
        }

        const finalCanvas = document.createElement('canvas');
        finalCanvas.width = targetW;
        finalCanvas.height = sliceH;
        const fctx = finalCanvas.getContext('2d');
        fctx.imageSmoothingEnabled = true;
        fctx.imageSmoothingQuality = 'high';
        fctx.drawImage(curCanvas, 0, 0, curW, curH, 0, 0, targetW, sliceH);
        curCanvas = finalCanvas;
      } else {
        curCanvas.width = targetW;
        curCanvas.height = sliceH;
        const ctx = curCanvas.getContext('2d');
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = 'high';
        ctx.drawImage(img, 0, srcYStart, item.width, srcH, 0, 0, targetW, sliceH);
      }

      const encoded = await canvasToBytes(curCanvas, outMime, 0.92);
      results.push({
        bytes: encoded.bytes,
        mime: encoded.mime,
        ext: extFromMime(encoded.mime),
        width: targetW,
        height: sliceH
      });

      destYCursor += sliceH;
    }

    return results;
  }

  // =========================================================
  // 원자적 Git Tree 커밋 발행 (단일 커밋으로 회차 업로드 & 영구 링크 생성)
  // =========================================================
  function setUploadProgress(label, pct) {
    $('upload-progress-wrap').hidden = false;
    $('upload-progress-label').textContent = label;
    $('upload-progress-pct').textContent = `${Math.round(pct)}%`;
    $('upload-progress-fill').style.width = `${Math.min(100, Math.max(0, pct))}%`;
  }

  async function publishEpisode() {
    const title = $('input-title').value.trim();
    const series = $('input-series').value.trim();
    const epPin = $('input-ep-pin').value.trim();
    let slug = sanitizeSlug($('input-slug').value);

    if (!title) {
      showToast('회차 제목을 입력해 주세요.');
      $('input-title').focus();
      return;
    }
    if (!slug) {
      slug = generateSlug();
      $('input-slug').value = slug;
    }
    if (epPin && !/^\d{4,12}$/.test(epPin)) {
      showToast('열람 PIN 번호는 숫자 4~12자리로 입력하거나 비워두세요.');
      $('input-ep-pin').focus();
      return;
    }
    if (!cutQueue.length) {
      showToast('업로드할 웹툰 이미지를 추가해 주세요.');
      return;
    }
    if (!localBridgeActive && !sessionGhToken) {
      $('token-modal').hidden = false;
      showToast('먼저 GitHub 업로드 토큰을 1회 연결해 주세요.');
      return;
    }

    const resizeMode = $('select-resize-mode').value;
    const outMime = $('select-format').value;
    const autoSlice = $('chk-auto-slice').checked;

    $('btn-publish').disabled = true;
    $('publish-result-card').hidden = true;

    try {
      // 1단계: 가로 720px 리사이즈 및 분할 처리
      const processedSlices = [];
      for (let i = 0; i < cutQueue.length; i++) {
        setUploadProgress(`가로 720px 규격 최적화 중... (${i + 1}/${cutQueue.length})`, (i / cutQueue.length) * 30);
        const slices = await processSingleItemToSlices(cutQueue[i], resizeMode, outMime, autoSlice);
        processedSlices.push(...slices);
      }

      // 2단계: 선택적 열람 PIN AES-256-GCM 암호화
      let pinProtected = false;
      let pinSaltHex = '';
      let pinCheckB64 = '';
      const pinIterations = 150000;
      let epAesKey = null;

      if (epPin) {
        pinProtected = true;
        const saltBytes = crypto.getRandomValues(new Uint8Array(16));
        pinSaltHex = bytesToHex(saltBytes);
        epAesKey = await deriveAesKeyFromPin(epPin, saltBytes, pinIterations);
        const checkEnc = await aesEncryptBytes(epAesKey, new TextEncoder().encode('WT720_OK'));
        pinCheckB64 = bytesToBase64(checkEnc);
      }

      const uploadEntries = [];
      const cutsMeta = [];

      for (let i = 0; i < processedSlices.length; i++) {
        const s = processedSlices[i];
        const num = String(i + 1).padStart(3, '0');
        let payloadBytes = s.bytes;
        let fileName = `${num}.${s.ext}`;

        if (pinProtected && epAesKey) {
          setUploadProgress(`열람 PIN AES-256 암호화 중... (${i + 1}/${processedSlices.length})`, 30 + (i / processedSlices.length) * 15);
          payloadBytes = await aesEncryptBytes(epAesKey, s.bytes);
          fileName = `${num}.enc`;
        }

        uploadEntries.push({
          repoPath: `episodes/${slug}/${fileName}`,
          b64: bytesToBase64(payloadBytes)
        });

        cutsMeta.push({
          file: fileName,
          mime: s.mime,
          width: s.width,
          height: s.height,
          encrypted: pinProtected
        });
      }

      // 3단계: Git Blob 병렬 업로드
      const treeItems = [];
      let uploadedBlobs = 0;
      const concurrency = 4;
      let cursor = 0;

      async function blobWorker() {
        while (cursor < uploadEntries.length) {
          const idx = cursor++;
          const entry = uploadEntries[idx];
          const blobRes = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/blobs`, 'POST', {
            content: entry.b64,
            encoding: 'base64'
          });
          treeItems[idx] = {
            path: entry.repoPath,
            mode: '100644',
            type: 'blob',
            sha: blobRes.sha
          };
          uploadedBlobs++;
          setUploadProgress(
            `영구 저장소로 원고 전송 중... (${uploadedBlobs}/${uploadEntries.length})`,
            45 + (uploadedBlobs / uploadEntries.length) * 40
          );
        }
      }

      await Promise.all(Array.from({ length: Math.min(concurrency, uploadEntries.length) }, () => blobWorker()));

      // 4단계: meta.json 및 최신 index.json 병합
      setUploadProgress('회차 메타데이터 및 영구 링크 등록 중...', 88);

      const createdAt = new Date().toISOString();
      const metaObj = {
        slug,
        series,
        title,
        createdAt,
        pinProtected,
        ...(pinProtected
          ? { pinSalt: pinSaltHex, pinIterations, pinCheck: pinCheckB64 }
          : {}),
        cuts: cutsMeta
      };

      const latestIndex = await fetchLatestIndexFromApiOrRaw();
      const filteredEps = (latestIndex.episodes || []).filter((e) => e.slug !== slug);
      filteredEps.unshift({
        slug,
        series,
        title,
        createdAt,
        cutCount: cutsMeta.length,
        pinProtected,
        files: [...uploadEntries.map((u) => u.repoPath), `episodes/${slug}/meta.json`]
      });

      const nextIndexObj = {
        updatedAt: createdAt,
        episodes: filteredEps
      };

      const metaBlob = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/blobs`, 'POST', {
        content: utf8ToBase64(JSON.stringify(metaObj, null, 2)),
        encoding: 'base64'
      });
      const indexBlob = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/blobs`, 'POST', {
        content: utf8ToBase64(JSON.stringify(nextIndexObj, null, 2)),
        encoding: 'base64'
      });

      treeItems.push(
        { path: `episodes/${slug}/meta.json`, mode: '100644', type: 'blob', sha: metaBlob.sha },
        { path: 'episodes/index.json', mode: '100644', type: 'blob', sha: indexBlob.sha }
      );

      // 5단계: 단일 커밋 & 브랜치 업데이트
      const refData = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/ref/heads/${siteConfig.branch}`);
      const latestCommitSha = refData.object.sha;
      const commitData = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/commits/${latestCommitSha}`);

      const newTree = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/trees`, 'POST', {
        base_tree: commitData.tree.sha,
        tree: treeItems
      });

      const newCommit = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/commits`, 'POST', {
        message: `feat(episode): publish ${slug} (${title})`,
        tree: newTree.sha,
        parents: [latestCommitSha]
      });

      await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/refs/heads/${siteConfig.branch}`, 'PATCH', {
        sha: newCommit.sha
      });

      setUploadProgress('업로드 및 영구 공유 링크 발급 완료!', 100);

      const permanentUrl = buildPermanentEpisodeUrl(slug);
      $('result-ep-title').textContent = pinProtected
        ? `🔒 PIN 보호 영구 링크가 발급되었습니다! (열람 PIN: ${epPin})`
        : '✅ 영구 공유 링크가 발급되었습니다!';
      $('result-share-url').value = permanentUrl;
      $('btn-open-result-url').href = permanentUrl;
      $('publish-result-card').hidden = false;

      // 다음 회차를 위해 새 슬러그 준비 & 목록 갱신 (캐시 우회 세션 메모리 즉시 반영)
      const newEpRecord = filteredEps.find((e) => e.slug === slug);
      if (newEpRecord) {
        recentDeletedSet.delete(slug);
        recentPublishedMap.set(slug, newEpRecord);
      }
      $('input-slug').value = generateSlug();
      refreshSlugPreview();
      publishedEpisodes = filteredEps;
      renderEpisodeList();
      showToast('업로드 완료! 발급된 영구 링크를 바로 공유하실 수 있습니다.');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      showToast(`업로드 오류: ${err.message}`, 4200);
      setUploadProgress(`오류 발생: ${err.message}`, 0);
    } finally {
      $('btn-publish').disabled = cutQueue.length === 0;
    }
  }

  // =========================================================
  // 업로드된 회차 목록 조회 및 삭제
  // =========================================================
  function mergeWithSessionChanges(idxObj) {
    const baseList = Array.isArray(idxObj?.episodes) ? [...idxObj.episodes] : [];
    const filtered = baseList.filter((ep) => !recentDeletedSet.has(ep.slug));
    for (const [slug, rec] of recentPublishedMap.entries()) {
      if (!filtered.some((e) => e.slug === slug)) {
        filtered.unshift(rec);
      }
    }
    return {
      updatedAt: idxObj?.updatedAt || new Date().toISOString(),
      episodes: filtered
    };
  }

  async function fetchLatestIndexFromApiOrRaw() {
    // 1) 인증 상태: 최신 커밋 SHA 기준으로 조회해 GitHub 60초 브랜치 캐시를 완전히 우회
    if (localBridgeActive || sessionGhToken) {
      try {
        const refData = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/ref/heads/${siteConfig.branch}`);
        const headSha = refData?.object?.sha || siteConfig.branch;
        const fileRes = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/contents/episodes/index.json?ref=${headSha}`);
        if (fileRes.content) {
          const jsonStr = new TextDecoder().decode(base64ToBytes(fileRes.content));
          return mergeWithSessionChanges(JSON.parse(jsonStr));
        }
      } catch {
        // fallback below
      }
    }

    // 2) 비인증 상태(토큰 입력 전 스튜디오 진입): 공개 GitHub API + Raw + 로컬 중 가장 최신 updatedAt 선택
    const bust = `_ts=${Date.now()}`;
    const results = [];

    try {
      const pubApi = await fetch(
        `https://api.github.com/repos/${siteConfig.owner}/${siteConfig.repo}/contents/episodes/index.json?ref=${siteConfig.branch}&${bust}`,
        { cache: 'no-store', headers: { Accept: 'application/vnd.github+json' } }
      );
      if (pubApi.ok) {
        const fileRes = await pubApi.json();
        if (fileRes.content) {
          const jsonStr = new TextDecoder().decode(base64ToBytes(fileRes.content));
          results.push(JSON.parse(jsonStr));
        }
      }
    } catch {}

    for (const u of [`${RAW_BASE_URL}episodes/index.json?${bust}`, `./episodes/index.json?${bust}`]) {
      try {
        const r = await fetch(u, { cache: 'no-store' });
        if (r.ok) results.push(await r.json());
      } catch {}
    }

    if (results.length) {
      results.sort((a, b) => {
        const countDiff = (b.episodes?.length || 0) - (a.episodes?.length || 0);
        const tA = Date.parse(a.updatedAt || 0) || 0;
        const tB = Date.parse(b.updatedAt || 0) || 0;
        if (tB !== tA) return tB - tA;
        return countDiff;
      });
      return mergeWithSessionChanges(results[0]);
    }

    return mergeWithSessionChanges({ updatedAt: new Date().toISOString(), episodes: [] });
  }

  async function loadEpisodeList() {
    const idxData = await fetchLatestIndexFromApiOrRaw();
    publishedEpisodes = idxData.episodes || [];
    renderEpisodeList();
  }

  function renderEpisodeList() {
    $('ep-count-badge').textContent = String(publishedEpisodes.length);
    const wrap = $('episode-list');
    if (!publishedEpisodes.length) {
      wrap.innerHTML = '<p class="empty-msg">아직 업로드된 회차가 없습니다.</p>';
      return;
    }

    wrap.innerHTML = '';
    publishedEpisodes.forEach((ep) => {
      const shareUrl = buildPermanentEpisodeUrl(ep.slug);
      const row = document.createElement('div');
      row.className = 'ep-row';
      row.innerHTML = `
        <div class="ep-info">
          <div class="ep-title-line">
            <span class="ep-name">${ep.series ? `[${escapeHtml(ep.series)}] ` : ''}${escapeHtml(ep.title)}</span>
            ${
              ep.pinProtected
                ? '<span class="badge-lock">🔒 열람 PIN 잠금</span>'
                : '<span class="badge-open">🌐 링크 공개</span>'
            }
          </div>
          <div class="ep-sub">ID: ${escapeHtml(ep.slug)} · ${ep.cutCount || 0}컷 · ${formatDate(ep.createdAt)}</div>
        </div>
        <div class="ep-actions">
          <button type="button" class="mini-btn accent" data-act="copy">🔗 영구 링크 복사</button>
          <a href="${shareUrl}" target="_blank" rel="noopener" class="mini-btn" style="text-decoration:none;">👁️ 뷰어 열기 ↗</a>
          <button type="button" class="mini-btn danger" data-act="delete">🗑️ 삭제</button>
        </div>
      `;

      row.querySelector('[data-act="copy"]').addEventListener('click', () => copyText(shareUrl));
      row.querySelector('[data-act="delete"]').addEventListener('click', () => deleteEpisode(ep));
      wrap.appendChild(row);
    });
  }

  async function deleteEpisode(ep) {
    if (!confirm(`'${ep.title}' 회차와 영구 링크를 삭제하시겠습니까?`)) return;

    try {
      const latestIndex = await fetchLatestIndexFromApiOrRaw();
      const target = (latestIndex.episodes || []).find((x) => x.slug === ep.slug) || ep;
      const nextEps = (latestIndex.episodes || []).filter((x) => x.slug !== ep.slug);

      const refData = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/ref/heads/${siteConfig.branch}`);
      const latestCommitSha = refData.object.sha;
      const commitData = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/commits/${latestCommitSha}`);

      const deleteTreeItems = (target.files || [`episodes/${ep.slug}/meta.json`]).map((p) => ({
        path: p,
        mode: '100644',
        type: 'blob',
        sha: null
      }));

      const nextIndexBlob = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/blobs`, 'POST', {
        content: utf8ToBase64(JSON.stringify({ updatedAt: new Date().toISOString(), episodes: nextEps }, null, 2)),
        encoding: 'base64'
      });

      deleteTreeItems.push({
        path: 'episodes/index.json',
        mode: '100644',
        type: 'blob',
        sha: nextIndexBlob.sha
      });

      const newTree = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/trees`, 'POST', {
        base_tree: commitData.tree.sha,
        tree: deleteTreeItems
      });

      const newCommit = await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/commits`, 'POST', {
        message: `chore(episode): delete ${ep.slug}`,
        tree: newTree.sha,
        parents: [latestCommitSha]
      });

      await ghApiRequest(`/repos/${siteConfig.owner}/${siteConfig.repo}/git/refs/heads/${siteConfig.branch}`, 'PATCH', {
        sha: newCommit.sha
      });

      recentPublishedMap.delete(ep.slug);
      recentDeletedSet.add(ep.slug);
      publishedEpisodes = nextEps;
      renderEpisodeList();
      showToast('회차가 삭제되었습니다.');
    } catch (err) {
      showToast(`삭제 실패: ${err.message}`, 3600);
    }
  }

  // =========================================================
  // 엔트리포인트
  // =========================================================
  document.addEventListener('DOMContentLoaded', () => {
    bindPinKeypads();
    const params = new URLSearchParams(location.search);
    const epSlug = sanitizeSlug(params.get('ep') || '');

    if (epSlug) {
      initReaderMode(epSlug);
    } else {
      initStudioMode();
    }
  });
})();
