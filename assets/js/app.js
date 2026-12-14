/**
 * ZY Private Portfolio · Web Crypto API (PBKDF2-SHA256 + AES-256-GCM) 解密与交互引擎
 * 零明文个人信息与项目数据，全部从 vault/manifest.enc 与 vault/b/*.enc 流式解密呈现
 */

(function () {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const SESSION_PWD_KEY = "zy_vault_session_pass_v1";

  // 运行时状态（仅驻留内存）
  let aesKey = null;
  let DATA = null;
  let activeProjectCat = "all";
  let activePhotoGroup = "all";
  let currentProject = null;
  let currentSlideIdx = 0;
  let currentModalMode = "single"; // "single" | "grid"
  let currentPhotoList = [];
  let currentPhotoIdx = 0;
  let toastTimer = null;

  // 解密图片 Blob URL 内存缓存与并发限流队列
  const blobUrlCache = new Map();
  const inflightMap = new Map();
  let activeFetches = 0;
  const MAX_CONCURRENT = 6;
  const fetchQueue = [];
  let lazyImgObserver = null;

  /* =========================================================
     1. Web Crypto API 端到端强解密核心
     ========================================================= */
  function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveAesKey(password, meta) {
    const enc = new TextEncoder();
    const keyMat = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: base64ToBytes(meta.salt),
        iterations: meta.iterations,
        hash: "SHA-256"
      },
      keyMat,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
  }

  async function decryptBuffer(arrayBuffer, key) {
    const bytes = new Uint8Array(arrayBuffer);
    if (bytes.byteLength < 29) throw new Error("Corrupted ciphertext");
    const iv = bytes.slice(0, 12);
    const body = bytes.slice(12);
    return crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, body);
  }

  function runNextFetch() {
    if (activeFetches >= MAX_CONCURRENT || fetchQueue.length === 0) return;
    const job = fetchQueue.shift();
    activeFetches++;
    job()
      .catch(() => {})
      .finally(() => {
        activeFetches--;
        runNextFetch();
      });
  }

  function loadEncryptedImageUrl(encPath, priority = false) {
    if (!encPath || !aesKey) return Promise.resolve("");
    if (blobUrlCache.has(encPath)) return Promise.resolve(blobUrlCache.get(encPath));
    if (inflightMap.has(encPath)) return inflightMap.get(encPath);

    const p = new Promise((resolve, reject) => {
      const task = async () => {
        try {
          const resp = await fetch(encPath, { cache: "force-cache" });
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const buf = await resp.arrayBuffer();
          const plain = await decryptBuffer(buf, aesKey);
          const url = URL.createObjectURL(new Blob([plain], { type: "image/jpeg" }));
          blobUrlCache.set(encPath, url);
          resolve(url);
        } catch (err) {
          reject(err);
        } finally {
          inflightMap.delete(encPath);
        }
      };
      if (priority) fetchQueue.unshift(task);
      else fetchQueue.push(task);
      runNextFetch();
    });

    inflightMap.set(encPath, p);
    return p;
  }

  function hydrateImgElement(imgEl, priority = false) {
    if (!imgEl) return;
    const encPath = imgEl.getAttribute("data-enc-src");
    if (!encPath || imgEl.dataset.hydrated === encPath) return;
    imgEl.dataset.hydrated = encPath;
    loadEncryptedImageUrl(encPath, priority)
      .then((blobUrl) => {
        if (!blobUrl) return;
        imgEl.src = blobUrl;
        imgEl.classList.add("is-loaded");
        const wrap = imgEl.parentElement;
        if (wrap) wrap.classList.remove("img-skeleton");
      })
      .catch(() => {
        delete imgEl.dataset.hydrated;
      });
  }

  function observeEncryptedImages(root = document) {
    const targets = $$("img[data-enc-src]", root);
    if (!("IntersectionObserver" in window)) {
      targets.forEach((img) => hydrateImgElement(img));
      return;
    }
    if (!lazyImgObserver) {
      lazyImgObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              hydrateImgElement(entry.target);
              lazyImgObserver.unobserve(entry.target);
            }
          });
        },
        { rootMargin: "320px 0px" }
      );
    }
    targets.forEach((img) => {
      if (img.dataset.hydrated === img.getAttribute("data-enc-src")) return;
      lazyImgObserver.observe(img);
    });
  }

  /* =========================================================
     2. 密码解锁流程
     ========================================================= */
  async function attemptUnlock(password, silent = false) {
    const errEl = $("#lockError");
    const btn = $("#unlockBtn");
    const btnTxt = $(".lock-btn-text", btn);

    if (!silent) {
      errEl.textContent = "";
      btn.disabled = true;
      btnTxt.textContent = "正在验证加密密钥…";
    }

    try {
      const [metaResp, manifestResp] = await Promise.all([
        fetch("vault/meta.json", { cache: "no-store" }),
        fetch("vault/manifest.enc", { cache: "no-store" })
      ]);
      if (!metaResp.ok || !manifestResp.ok) {
        throw new Error("VAULT_MISSING");
      }
      const meta = await metaResp.json();
      const encManifest = await manifestResp.arrayBuffer();
      const key = await deriveAesKey(password.trim(), meta);
      const plainBuf = await decryptBuffer(encManifest, key);
      const parsed = JSON.parse(new TextDecoder().decode(plainBuf));

      aesKey = key;
      DATA = parsed;
      try {
        sessionStorage.setItem(SESSION_PWD_KEY, password.trim());
      } catch (_) {}

      mountUnlockedSite();
      $("#lockGate").classList.add("is-hidden");
      document.body.classList.remove("is-locked");
      document.title = `${DATA.profile.name} ${DATA.profile.enName}｜软装设计师 · 个人网页简历与完整作品策展`;
    } catch (e) {
      if (!silent) {
        if (e && e.message === "VAULT_MISSING") {
          errEl.textContent = "加密资源加载失败，请通过 HTTPS 链接或本地服务访问。";
        } else {
          errEl.textContent = "访问密码不正确，请核对后重试。";
        }
        $("#passwordInput").focus();
        $("#passwordInput").select();
      } else {
        try { sessionStorage.removeItem(SESSION_PWD_KEY); } catch (_) {}
      }
    } finally {
      if (!silent) {
        btn.disabled = false;
        btnTxt.textContent = "验证并解锁展厅";
      }
    }
  }

  function lockSite() {
    try { sessionStorage.removeItem(SESSION_PWD_KEY); } catch (_) {}
    blobUrlCache.forEach((url) => URL.revokeObjectURL(url));
    blobUrlCache.clear();
    aesKey = null;
    DATA = null;
    $("#appShell").innerHTML = "";
    $("#appShell").hidden = true;
    document.title = "ZY · Private Portfolio";
    $("#passwordInput").value = "";
    $("#lockError").textContent = "";
    $("#lockGate").classList.remove("is-hidden");
    document.body.classList.add("is-locked");
    window.scrollTo(0, 0);
  }

  /* =========================================================
     3. 解锁后渲染完整高定网页简历（严格零人物照外溢）
     ========================================================= */
  function mountUnlockedSite() {
    const p = DATA.profile;
    const c = DATA.contact;
    const shell = $("#appShell");

    shell.innerHTML = `
      <header class="site-header" id="siteHeader">
        <div class="container nav-inner">
          <a href="#top" class="brand" aria-label="返回顶部">
            <span class="brand-en">${p.enName.toUpperCase()}</span>
            <span class="brand-zh">${p.name} · 软装设计</span>
          </a>

          <nav class="nav-links" id="navLinks" aria-label="主导航">
            <a href="#about">个人简介</a>
            <a href="#experience">工作履历</a>
            <a href="#projects">全部项目 (${DATA.projects.length})</a>
            <a href="#photography">摄影作品 (${DATA.photography.items.length})</a>
            <a href="#vision">职业愿景</a>
          </nav>

          <div class="nav-actions">
            <button type="button" class="btn-ghost" id="btnLock" title="立即锁定隐私页面">锁定</button>
            <button type="button" class="btn-ghost" id="btnPrint" title="打印或另存为 PDF">存为 PDF</button>
            <a href="#contact" class="btn-nav-contact">联系我</a>
            <button type="button" class="mobile-menu-btn" id="mobileMenuBtn" aria-label="菜单" aria-expanded="false">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><line x1="4" y1="7" x2="20" y2="7"></line><line x1="4" y1="12" x2="20" y2="12"></line><line x1="4" y1="17" x2="20" y2="17"></line></svg>
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        <!-- 首屏封面：纯粹建筑与软装空间主视觉（不放生活人物照） -->
        <section class="hero">
          <div class="container hero-grid">
            <div class="hero-copy reveal">
              <div class="hero-kicker">
                <span class="hero-kicker-dot"></span>
                <span>Soft Furnishing &amp; Spatial Aesthetics · Curated Portfolio</span>
              </div>
              <div class="hero-name-row">
                <h1 class="hero-name">${p.name}</h1>
                <span class="hero-en-name">${p.enName}</span>
              </div>
              <p class="hero-role">${p.title}</p>
              <p class="hero-slogan">${p.slogan}</p>

              <div class="hero-stats">
                ${p.stats
                  .map(
                    (s) => `
                  <div class="stat-item">
                    <div class="stat-val">${s.value}</div>
                    <div class="stat-lbl">${s.label}</div>
                  </div>`
                  )
                  .join("")}
              </div>

              <div class="hero-cta">
                <a href="#projects" class="btn-primary">
                  <span>浏览 29 套完整项目方案</span>
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"></line><polyline points="12 5 19 12 12 19"></polyline></svg>
                </a>
                <a href="#experience" class="btn-outline">查看软装成长履历</a>
              </div>

              <div class="hero-meta-tags">
                <span>坐标：${c.city}</span>
                <span>·</span>
                <span>${p.education}</span>
                <span>·</span>
                <span>私密加密展厅已解锁</span>
              </div>
            </div>

            <div class="hero-visual reveal">
              <div class="hero-space-frame">
                <div class="hero-space-media img-skeleton">
                  <img class="enc-img" data-enc-src="${p.heroImage}" alt="${p.heroImageCaption}" />
                </div>
                <div class="hero-space-cap">
                  <span>${p.heroImageCaption}</span>
                  <span>Selected Space</span>
                </div>
              </div>
              <div class="palette-strip">
                <span class="palette-strip-label">Signature Palette</span>
                <div class="palette-swatches">
                  ${p.heroPalette
                    .map((sw) => `<span class="swatch-dot" style="background:${sw.hex}" title="${sw.name} ${sw.hex}"></span>`)
                    .join("")}
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- 01 个人简介 -->
        <section class="section section--subtle" id="about">
          <div class="container">
            <div class="section-head reveal">
              <div>
                <div class="eyebrow">01 / About &amp; Philosophy</div>
                <h2 class="section-title">个人简介与设计壁垒</h2>
              </div>
              <p class="section-desc">4 年大型商业空间与样板房软装全案积淀 + 2 年高端改善私宅软装深耕，用“硬装理性骨架”护航“软装诗意落地”。</p>
            </div>

            <div class="about-grid">
              <div class="about-left reveal">
                <div class="info-card">
                  <div class="info-card-title">Personal Profile · 基本档案</div>
                  <div class="info-list">
                    <div class="info-row"><span class="info-key">姓名 / 性别</span><span class="info-val">${p.name} · ${p.gender}</span></div>
                    <div class="info-row"><span class="info-key">年龄</span><span class="info-val">${p.age}</span></div>
                    <div class="info-row"><span class="info-key">毕业院校与专业</span><span class="info-val">${p.education}</span></div>
                    <div class="info-row"><span class="info-key">求职意向</span><span class="info-val">${c.targetRole}</span></div>
                    <div class="info-row"><span class="info-key">意向城市</span><span class="info-val">${c.city}</span></div>
                  </div>
                </div>

                <div class="about-accent-card">
                  <div class="about-accent-kicker">Core Advantage · 核心差异化优势</div>
                  <p class="about-accent-quote">“懂硬装结构、尺度与灯光收口的软装设计师，才能让每一张打动人心的软装情绪板，在真实空间里 1:1 优雅落地。”</p>
                </div>
              </div>

              <div class="about-right reveal">
                <div class="bio-text">${p.bioParagraphs.map((t) => `<p>${t}</p>`).join("")}</div>
                <div class="pillars-grid">
                  ${p.corePillars
                    .map(
                      (item) => `
                    <article class="pillar-card">
                      <div class="pillar-num">${item.num}</div>
                      <h3 class="pillar-title">${item.title}</h3>
                      <p class="pillar-desc">${item.desc}</p>
                    </article>`
                    )
                    .join("")}
                </div>
                <div class="tools-bar">
                  ${p.tools.map((t) => `<span class="tool-chip">${t.name}<em>${t.level}</em></span>`).join("")}
                </div>
              </div>
            </div>

            <div class="workflow-strip reveal">
              <div class="workflow-head">
                <h3>软装全链路交付方法论</h3>
                <span>End-to-End Soft Furnishing Workflow</span>
              </div>
              <div class="workflow-steps">
                ${p.workflow
                  .map(
                    (w) => `
                  <div class="wf-step">
                    <div class="wf-num">${w.step}</div>
                    <div class="wf-title">${w.title}</div>
                    <div class="wf-en">${w.en}</div>
                  </div>`
                  )
                  .join("")}
              </div>
            </div>
          </div>
        </section>

        <!-- 02 工作履历 -->
        <section class="section" id="experience">
          <div class="container">
            <div class="section-head reveal">
              <div>
                <div class="eyebrow">02 / Career Evolution</div>
                <h2 class="section-title">职业履历与软装进阶</h2>
              </div>
              <p class="section-desc">从早期公建展陈一线搭建，到独立操盘多套商业地产软装方案巨册，再到聚焦高端私宅软装搭配与采购落地。</p>
            </div>
            <div class="timeline" id="experienceTimeline"></div>
          </div>
        </section>

        <!-- 03 完整独立项目策展（全部 29 套方案各自独立、全页无删减） -->
        <section class="section section--subtle" id="projects">
          <div class="container">
            <div class="section-head reveal">
              <div>
                <div class="eyebrow">03 / Complete Portfolio Archive</div>
                <h2 class="section-title">完整项目与软装方案策展</h2>
              </div>
              <p class="section-desc">全部 29 个项目各自独立归档、完整呈现每一页方案与全部空间视角（含 79 页 / 58 页完整方案书，点开可切换「单页精览」或「全页总览」）。</p>
            </div>
            <div class="filter-bar reveal" id="projectFilterBar" role="tablist" aria-label="项目分类"></div>
            <div class="projects-grid" id="projectsGrid"></div>
          </div>
        </section>

        <!-- 04 摄影作品（唯一集中呈现全部 40 幅风景+人物摄影的板块） -->
        <section class="section section--dark" id="photography">
          <div class="container">
            <div class="section-head reveal">
              <div>
                <div class="eyebrow">04 / Photography Collection</div>
                <h2 class="section-title">摄影作品 · 光影与生活</h2>
              </div>
              <p class="section-desc">全部 40 幅风景光影与生活人物摄影统一集中于此板块策展，按分类自由浏览，点击任意画面即可全屏暗房赏析。</p>
            </div>

            <div class="photo-toolbar reveal">
              <p class="photo-manifesto">${DATA.photography.intro}</p>
              <div class="photo-filter-bar" id="photoFilterBar" role="tablist" aria-label="摄影作品分类"></div>
            </div>

            <div class="photo-gallery" id="photoGallery"></div>
          </div>
        </section>

        <!-- 05 职业愿景与计划 -->
        <section class="section" id="vision">
          <div class="container">
            <div class="section-head reveal">
              <div>
                <div class="eyebrow">05 / Vision &amp; Roadmap</div>
                <h2 class="section-title">职业愿景与成长计划</h2>
              </div>
              <p class="section-desc">保持长期主义的审美定力与务实自驱，在私宅与精品商业软装领域持续向上生长。</p>
            </div>

            <div class="vision-grid">
              <div class="vision-left reveal">
                <div class="vision-quote-card">
                  <div class="vision-quote-mark">“</div>
                  <blockquote class="vision-quote">${DATA.vision.quote}</blockquote>
                </div>
                <div class="vision-principles">
                  ${DATA.vision.principles
                    .map(
                      (pr) => `
                    <div class="vp-item">
                      <span class="vp-num">${pr.num}</span>
                      <div>
                        <h4>${pr.title}</h4>
                        <p>${pr.desc}</p>
                      </div>
                    </div>`
                    )
                    .join("")}
                </div>
              </div>

              <div class="vision-right reveal">
                <p class="vision-intro">${DATA.vision.philosophy}</p>
                <div class="roadmap-list">
                  ${DATA.vision.roadmap
                    .map(
                      (r) => `
                    <article class="roadmap-card">
                      <div class="roadmap-phase">${r.phase}</div>
                      <h3 class="roadmap-title">${r.title}</h3>
                      <div class="roadmap-tags">${r.tags.map((t) => `<span>${t}</span>`).join("")}</div>
                      <p class="roadmap-desc">${r.desc}</p>
                    </article>`
                    )
                    .join("")}
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- 06 联系与邀约 -->
        <section class="contact-section" id="contact">
          <div class="container">
            <div class="contact-box reveal">
              <div>
                <div class="eyebrow">06 / Get in Touch</div>
                <h2 class="contact-title">期待与热爱设计的团队相遇，<br />共创经得起时间打磨的空间。</h2>
                <p class="contact-sub">如果您正在寻找一位既懂硬装尺度与 3D 预演、又具备商业级软装策划功底与高定私宅选品落地能力的软装设计师，欢迎随时联系约谈。</p>
                <div class="contact-intent-pills">
                  <span>意向岗位：${c.targetRole}</span>
                  <span>意向城市：${c.city}</span>
                  <span>${c.status}</span>
                </div>
              </div>
              <div class="contact-cards" id="contactCards"></div>
            </div>

            <footer class="site-footer">
              <span>© 2026 ${p.name} ${p.enName} · 软装设计师私密加密个人简历与完整作品集</span>
              <span>AES-256-GCM Protected · 支持打印导出 PDF</span>
            </footer>
          </div>
        </section>
      </main>
    `;

    shell.hidden = false;

    renderExperience();
    renderProjectFilters();
    renderProjectsGrid();
    renderPhotoFilters();
    renderPhotoGallery();
    renderContactCards();
    bindUnlockedNavEvents();
    observeEncryptedImages(shell);
    initScrollReveal(shell);
    // 优先解密首屏 Hero 空间主图
    hydrateImgElement($(".hero-space-media img", shell), true);
  }

  /* =========================================================
     4. 履历 / 项目列表 / 摄影画廊渲染
     ========================================================= */
  function renderExperience() {
    $("#experienceTimeline").innerHTML = DATA.experience
      .map(
        (exp) => `
      <article class="exp-card reveal">
        <div class="exp-left">
          <div class="exp-period">${exp.period}</div>
          <span class="exp-focus-tag">${exp.focusTag}</span>
          <h3 class="exp-role">${exp.role}</h3>
          <div class="exp-track">${exp.track}</div>
        </div>
        <div class="exp-right">
          <p class="exp-summary">${exp.summary}</p>
          <ul class="exp-list">${exp.highlights.map((h) => `<li>${h}</li>`).join("")}</ul>
          ${
            exp.linkedProjects && exp.linkedProjects.length
              ? `<div class="exp-projects">
                  <span class="exp-projects-label">直达完整方案：</span>
                  ${exp.linkedProjects
                    .map((lp) => `<button type="button" class="exp-proj-link" data-open-project="${lp.id}">${lp.label} ↗</button>`)
                    .join("")}
                </div>`
              : ""
          }
        </div>
      </article>`
      )
      .join("");

    $$("[data-open-project]").forEach((btn) => {
      btn.addEventListener("click", () => openCaseModal(btn.getAttribute("data-open-project")));
    });
  }

  function renderProjectFilters() {
    const all = DATA.projects;
    const cats = [
      { key: "all", label: "全部独立项目", count: all.length },
      { key: "residential", label: "私宅软装与全案", count: all.filter((x) => x.category === "residential").length },
      { key: "commercial-soft", label: "商业软装完整方案书", count: all.filter((x) => x.category === "commercial-soft").length },
      { key: "model-sales", label: "样板房与营销中心", count: all.filter((x) => x.category === "model-sales").length },
      { key: "public-exhibition", label: "早期公建与展馆", count: all.filter((x) => x.category === "public-exhibition").length }
    ];

    $("#projectFilterBar").innerHTML = cats
      .map(
        (c) => `
      <button type="button" class="filter-btn ${c.key === activeProjectCat ? "is-active" : ""}" data-cat="${c.key}" role="tab" aria-selected="${c.key === activeProjectCat}">
        ${c.label}<span class="filter-count">${c.count}</span>
      </button>`
      )
      .join("");

    $$(".filter-btn", $("#projectFilterBar")).forEach((btn) => {
      btn.addEventListener("click", () => {
        activeProjectCat = btn.getAttribute("data-cat");
        renderProjectFilters();
        renderProjectsGrid();
      });
    });
  }

  function renderProjectsGrid() {
    const list =
      activeProjectCat === "all"
        ? DATA.projects
        : DATA.projects.filter((p) => p.category === activeProjectCat);

    const grid = $("#projectsGrid");
    grid.innerHTML = list
      .map(
        (proj) => `
      <article class="project-card" data-project-id="${proj.id}" tabindex="0" role="button" aria-label="打开完整方案：${proj.title}">
        <div class="project-thumb ${proj.isBook ? "project-thumb--book" : ""} img-skeleton">
          <img class="enc-img" data-enc-src="${proj.cover}" alt="${proj.title}" />
          <span class="project-tag-badge">${proj.categoryLabel}</span>
          <span class="project-img-count">${proj.isBook ? `完整 ${proj.gallery.length} 页` : `完整 ${proj.gallery.length} 张`}</span>
        </div>
        <div class="project-body">
          <div class="project-meta">
            <span>${proj.style}</span>
            <span class="project-year">${proj.year}</span>
          </div>
          <h3 class="project-title">${proj.title}</h3>
          <p class="project-summary">${proj.summary}</p>
          <div class="project-footer">
            <div class="project-swatches">
              ${proj.palette.map((sw) => `<span style="background:${sw.hex}" title="${sw.name}"></span>`).join("")}
            </div>
            <span class="project-open-hint">打开完整画册 →</span>
          </div>
        </div>
      </article>`
      )
      .join("");

    $$(".project-card", grid).forEach((card) => {
      const open = () => openCaseModal(card.getAttribute("data-project-id"));
      card.addEventListener("click", open);
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          open();
        }
      });
    });

    observeEncryptedImages(grid);
  }

  function renderPhotoFilters() {
    const all = DATA.photography.items;
    const groups = [
      { key: "all", label: `全部摄影 (${all.length})` },
      { key: "scenery", label: `风景与光影 (${all.filter((x) => x.group === "scenery").length})` },
      { key: "portrait", label: `人物与生活 (${all.filter((x) => x.group === "portrait").length})` }
    ];
    $("#photoFilterBar").innerHTML = groups
      .map(
        (g) => `
      <button type="button" class="photo-filter-btn ${g.key === activePhotoGroup ? "is-active" : ""}" data-pg="${g.key}" role="tab" aria-selected="${g.key === activePhotoGroup}">
        ${g.label}
      </button>`
      )
      .join("");

    $$(".photo-filter-btn", $("#photoFilterBar")).forEach((btn) => {
      btn.addEventListener("click", () => {
        activePhotoGroup = btn.getAttribute("data-pg");
        renderPhotoFilters();
        renderPhotoGallery();
      });
    });
  }

  function renderPhotoGallery() {
    currentPhotoList =
      activePhotoGroup === "all"
        ? DATA.photography.items
        : DATA.photography.items.filter((x) => x.group === activePhotoGroup);

    const gallery = $("#photoGallery");
    gallery.innerHTML = currentPhotoList
      .map(
        (item, idx) => `
      <article class="photo-item ${item.wide ? "photo-item--wide" : ""}" data-photo-idx="${idx}" tabindex="0" role="button" aria-label="赏析摄影作品：${item.title}">
        <div class="photo-media img-skeleton">
          <img class="enc-img" data-enc-src="${item.src}" alt="${item.title}" />
          <span class="photo-group-pill">${item.groupLabel}</span>
        </div>
        <div class="photo-caption">
          <div class="photo-caption-top">
            <span class="photo-title">${item.title}</span>
            <span class="photo-en">${item.enTitle}</span>
          </div>
          <p class="photo-note">${item.note}</p>
          ${
            item.palette && item.palette.length
              ? `<div class="photo-palette">
                  <span class="photo-palette-lbl">自然色卡</span>
                  ${item.palette.map((hex) => `<span class="dot" style="background:${hex}" title="${hex}"></span>`).join("")}
                </div>`
              : ""
          }
        </div>
      </article>`
      )
      .join("");

    $$(".photo-item", gallery).forEach((el) => {
      const open = () => openPhotoModal(Number(el.getAttribute("data-photo-idx")));
      el.addEventListener("click", open);
      el.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          open();
        }
      });
    });

    observeEncryptedImages(gallery);
  }

  function renderContactCards() {
    const c = DATA.contact;
    const rows = [
      { key: "PHONE · 电话", val: c.phone },
      { key: "WECHAT · 微信", val: c.wechat },
      { key: "EMAIL · 邮箱", val: c.email }
    ];
    $("#contactCards").innerHTML = rows
      .map(
        (r) => `
      <div class="contact-row">
        <div class="contact-row-left">
          <span class="contact-lbl">${r.key}</span>
          <span class="contact-val">${r.val}</span>
        </div>
        <button type="button" class="copy-btn" data-copy="${r.val}">复制</button>
      </div>`
      )
      .join("");

    $$(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (DATA.contact.isPlaceholder) {
          showToast("请先在本地 source_data.json 中填入真实联系方式后重新加密发布");
          return;
        }
        const txt = btn.getAttribute("data-copy");
        navigator.clipboard?.writeText(txt).then(() => showToast(`已复制：${txt}`));
      });
    });
  }

  /* =========================================================
     5. 双模式完整方案画册灯箱（单页精览 + 全页总览）
     ========================================================= */
  function openCaseModal(projectId) {
    const proj = DATA.projects.find((p) => p.id === projectId);
    if (!proj) return;
    currentProject = proj;
    currentSlideIdx = 0;

    $("#caseTopBadge").textContent = `${proj.categoryLabel} · 完整 ${proj.gallery.length} ${proj.isBook ? "页" : "张"}`;
    $("#caseTopTitle").textContent = proj.title;

    $("#caseInfo").innerHTML = `
      <div class="case-cat">${proj.categoryLabel} · ${proj.year}</div>
      <h3 class="case-title">${proj.title}</h3>
      <div class="case-subtitle">${proj.subtitle}</div>
      <dl class="case-specs">
        <div><dt>风格</dt><dd>${proj.style}</dd></div>
        <div><dt>规模</dt><dd>${proj.area}</dd></div>
        <div><dt>职责</dt><dd>${proj.role}</dd></div>
      </dl>
      <div class="case-palette-box">
        <div class="case-section-lbl">软装主色盘 · Color Palette</div>
        <div class="case-palette-grid">
          ${proj.palette
            .map(
              (sw) => `
            <div class="case-swatch">
              <div class="case-swatch-color" style="background:${sw.hex}"></div>
              <div class="case-swatch-name">${sw.name}</div>
            </div>`
            )
            .join("")}
        </div>
      </div>
      <div class="case-section-lbl">设计叙事 · Overview</div>
      <p class="case-summary">${proj.summary}</p>
      <div class="case-section-lbl">核心亮点 · Highlights</div>
      <ul class="case-highlights">${proj.highlights.map((h) => `<li>${h}</li>`).join("")}</ul>
    `;

    // 构建底部缩略图条（懒解密）
    const thumbsEl = $("#caseThumbs");
    thumbsEl.innerHTML = proj.gallery
      .map(
        (g, idx) => `
      <button type="button" class="case-thumb ${idx === 0 ? "is-active" : ""}" data-slide="${idx}" aria-label="第 ${idx + 1} 张">
        <img class="enc-img" data-enc-src="${g.src}" alt="${g.caption}" />
        <span class="case-thumb-num">${idx + 1}</span>
      </button>`
      )
      .join("");

    $$(".case-thumb", thumbsEl).forEach((t) => {
      t.addEventListener("click", () => {
        currentSlideIdx = Number(t.getAttribute("data-slide"));
        updateCaseSlide();
      });
    });

    // 构建全页总览网格（仅在切到网格模式时懒解密可见项）
    $("#caseGridSummary").textContent = `《${proj.title}》完整收录全部 ${proj.gallery.length} ${proj.isBook ? "页原版方案" : "个空间视角"}`;
    const gridEl = $("#casePagesGrid");
    gridEl.innerHTML = proj.gallery
      .map(
        (g, idx) => `
      <button type="button" class="case-page-tile" data-jump-slide="${idx}">
        <div class="case-page-tile-img img-skeleton">
          <img class="enc-img" data-enc-src="${g.src}" alt="${g.caption}" />
        </div>
        <div class="case-page-tile-cap">${String(idx + 1).padStart(2, "0")} · ${g.caption}</div>
      </button>`
      )
      .join("");

    $$(".case-page-tile", gridEl).forEach((tile) => {
      tile.addEventListener("click", () => {
        currentSlideIdx = Number(tile.getAttribute("data-jump-slide"));
        setCaseModalMode("single");
        updateCaseSlide();
      });
    });

    setCaseModalMode("single");
    updateCaseSlide();
    observeEncryptedImages(thumbsEl);

    const bd = $("#caseModalBackdrop");
    bd.classList.add("is-open");
    bd.setAttribute("aria-hidden", "false");
    document.body.style.overflow = "hidden";
  }

  function setCaseModalMode(mode) {
    currentModalMode = mode;
    const isSingle = mode === "single";
    $("#caseSingleView").hidden = !isSingle;
    $("#caseGridView").hidden = isSingle;
    $("#modeSingleBtn").classList.toggle("is-active", isSingle);
    $("#modeGridBtn").classList.toggle("is-active", !isSingle);
    $("#modeSingleBtn").setAttribute("aria-selected", String(isSingle));
    $("#modeGridBtn").setAttribute("aria-selected", String(!isSingle));
    if (!isSingle) {
      observeEncryptedImages($("#casePagesGrid"));
    }
  }

  function updateCaseSlide() {
    if (!currentProject) return;
    const total = currentProject.gallery.length;
    currentSlideIdx = (currentSlideIdx + total) % total;
    const item = currentProject.gallery[currentSlideIdx];
    const myIdx = currentSlideIdx;
    const myProjId = currentProject.id;

    $("#caseImgCaption").textContent = item.caption;
    $("#caseImgCounter").textContent = `${String(currentSlideIdx + 1).padStart(2, "0")} / ${String(total).padStart(2, "0")}`;

    const imgEl = $("#caseMainImg");
    const spinner = $("#caseMainSpinner");
    spinner.classList.add("is-loading");
    imgEl.style.opacity = "0.25";

    loadEncryptedImageUrl(item.src, true).then((url) => {
      if (!currentProject || currentProject.id !== myProjId || currentSlideIdx !== myIdx) return;
      imgEl.src = url;
      imgEl.alt = item.caption;
      imgEl.style.opacity = "1";
      spinner.classList.remove("is-loading");
    });

    // 预解密相邻 2 张，确保连续翻页丝滑零等待
    [-1, 1, 2].forEach((offset) => {
      const ni = (currentSlideIdx + offset + total) % total;
      loadEncryptedImageUrl(currentProject.gallery[ni].src, false);
    });

    const thumbBtns = $$(".case-thumb", $("#caseThumbs"));
    thumbBtns.forEach((el, i) => {
      const active = i === currentSlideIdx;
      el.classList.toggle("is-active", active);
      if (active) {
        el.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
        hydrateImgElement($("img", el), true);
      }
    });
  }

  function closeCaseModal() {
    $("#caseModalBackdrop").classList.remove("is-open");
    $("#caseModalBackdrop").setAttribute("aria-hidden", "true");
    document.body.style.overflow = "";
    currentProject = null;
  }

  /* =========================================================
     6. 摄影作品全屏暗房赏片灯箱
     ========================================================= */
  function openPhotoModal(idx) {
    currentPhotoIdx = idx;
    updatePhotoSlide();
    const bd = $("#photoModalBackdrop");
    bd.classList.add("is-open");
    bd.setAttribute("aria-hidden", "false");
    document.body.style.overflow = "hidden";
  }

  function updatePhotoSlide() {
    const total = currentPhotoList.length;
    if (!total) return;
    currentPhotoIdx = (currentPhotoIdx + total) % total;
    const item = currentPhotoList[currentPhotoIdx];
    const myIdx = currentPhotoIdx;

    $("#photoModalTitle").textContent = `${item.title} · ${item.enTitle}`;
    $("#photoModalNote").textContent = item.note;
    $("#photoModalCounter").textContent = `${String(currentPhotoIdx + 1).padStart(2, "0")} / ${String(total).padStart(2, "0")}`;
    $("#photoModalPalette").innerHTML =
      item.palette && item.palette.length
        ? `<span class="photo-palette-lbl">自然色卡</span>${item.palette.map((h) => `<span class="dot" style="background:${h}"></span>`).join("")}`
        : "";

    const imgEl = $("#photoMainImg");
    const spinner = $("#photoMainSpinner");
    spinner.classList.add("is-loading");
    imgEl.style.opacity = "0.25";

    loadEncryptedImageUrl(item.src, true).then((url) => {
      if (currentPhotoIdx !== myIdx) return;
      imgEl.src = url;
      imgEl.alt = item.title;
      imgEl.style.opacity = "1";
      spinner.classList.remove("is-loading");
    });

    [-1, 1].forEach((offset) => {
      const ni = (currentPhotoIdx + offset + total) % total;
      loadEncryptedImageUrl(currentPhotoList[ni].src, false);
    });
  }

  function closePhotoModal() {
    $("#photoModalBackdrop").classList.remove("is-open");
    $("#photoModalBackdrop").setAttribute("aria-hidden", "true");
    document.body.style.overflow = "";
  }

  /* =========================================================
     7. 导航、滚屏显隐、快捷键与初始化
     ========================================================= */
  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.add("is-show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("is-show"), 2600);
  }

  function initScrollReveal(root) {
    const revealEls = $$(".reveal", root);
    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver(
        (entries) => {
          entries.forEach((e) => {
            if (e.isIntersecting) {
              e.target.classList.add("is-visible");
              io.unobserve(e.target);
            }
          });
        },
        { threshold: 0.06, rootMargin: "0px 0px -24px 0px" }
      );
      revealEls.forEach((el) => io.observe(el));
    } else {
      revealEls.forEach((el) => el.classList.add("is-visible"));
    }
  }

  function bindUnlockedNavEvents() {
    const header = $("#siteHeader");
    const sections = ["about", "experience", "projects", "photography", "vision"].map((id) =>
      document.getElementById(id)
    );
    const navAnchors = $$(".nav-links a");

    const onScroll = () => {
      if (!header) return;
      header.classList.toggle("is-scrolled", window.scrollY > 24);
      const y = window.scrollY + 140;
      let activeId = "";
      for (const sec of sections) {
        if (sec && sec.offsetTop <= y) activeId = sec.id;
      }
      navAnchors.forEach((a) => a.classList.toggle("is-active", a.getAttribute("href") === `#${activeId}`));
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();

    const menuBtn = $("#mobileMenuBtn");
    const navLinks = $("#navLinks");
    menuBtn.addEventListener("click", () => {
      const open = navLinks.classList.toggle("is-open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });
    navAnchors.forEach((a) =>
      a.addEventListener("click", () => {
        navLinks.classList.remove("is-open");
        menuBtn.setAttribute("aria-expanded", "false");
      })
    );

    $("#btnPrint").addEventListener("click", () => window.print());
    $("#btnLock").addEventListener("click", () => {
      lockSite();
      showToast("已重新锁定私密展厅");
    });
  }

  function bindStaticModalAndLockEvents() {
    // 密码表单
    $("#lockForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const val = $("#passwordInput").value;
      if (!val.trim()) return;
      attemptUnlock(val, false);
    });

    $("#togglePwdBtn").addEventListener("click", () => {
      const inp = $("#passwordInput");
      inp.type = inp.type === "password" ? "text" : "password";
    });

    // 作品灯箱
    $("#modeSingleBtn").addEventListener("click", () => setCaseModalMode("single"));
    $("#modeGridBtn").addEventListener("click", () => setCaseModalMode("grid"));
    $("#caseModalClose").addEventListener("click", closeCaseModal);
    $("#casePrevBtn").addEventListener("click", () => { currentSlideIdx--; updateCaseSlide(); });
    $("#caseNextBtn").addEventListener("click", () => { currentSlideIdx++; updateCaseSlide(); });
    $("#caseModalBackdrop").addEventListener("click", (e) => {
      if (e.target === $("#caseModalBackdrop")) closeCaseModal();
    });

    // 摄影灯箱
    $("#photoModalClose").addEventListener("click", closePhotoModal);
    $("#photoPrevBtn").addEventListener("click", () => { currentPhotoIdx--; updatePhotoSlide(); });
    $("#photoNextBtn").addEventListener("click", () => { currentPhotoIdx++; updatePhotoSlide(); });
    $("#photoModalBackdrop").addEventListener("click", (e) => {
      if (e.target === $("#photoModalBackdrop")) closePhotoModal();
    });

    // 键盘快捷键
    document.addEventListener("keydown", (e) => {
      const caseOpen = $("#caseModalBackdrop").classList.contains("is-open");
      const photoOpen = $("#photoModalBackdrop").classList.contains("is-open");
      if (!caseOpen && !photoOpen) return;
      if (e.key === "Escape") {
        if (caseOpen) closeCaseModal();
        if (photoOpen) closePhotoModal();
      } else if (e.key === "ArrowLeft") {
        if (caseOpen && currentModalMode === "single") { currentSlideIdx--; updateCaseSlide(); }
        else if (photoOpen) { currentPhotoIdx--; updatePhotoSlide(); }
      } else if (e.key === "ArrowRight") {
        if (caseOpen && currentModalMode === "single") { currentSlideIdx++; updateCaseSlide(); }
        else if (photoOpen) { currentPhotoIdx++; updatePhotoSlide(); }
      }
    });

    // 移动端滑动切图
    function enableSwipe(el, onLeft, onRight) {
      let sx = 0;
      el.addEventListener("touchstart", (e) => { sx = e.changedTouches[0].screenX; }, { passive: true });
      el.addEventListener("touchend", (e) => {
        const dx = e.changedTouches[0].screenX - sx;
        if (Math.abs(dx) > 45) dx < 0 ? onLeft() : onRight();
      }, { passive: true });
    }
    enableSwipe($(".case-main-img-wrap"), () => { currentSlideIdx++; updateCaseSlide(); }, () => { currentSlideIdx--; updateCaseSlide(); });
    enableSwipe($(".photo-modal-stage"), () => { currentPhotoIdx++; updatePhotoSlide(); }, () => { currentPhotoIdx--; updatePhotoSlide(); });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindStaticModalAndLockEvents();
    // 同一标签页刷新时自动延续本次会话解锁，关闭标签页自动重新上锁
    let saved = "";
    try { saved = sessionStorage.getItem(SESSION_PWD_KEY) || ""; } catch (_) {}
    if (saved) {
      attemptUnlock(saved, true);
    } else {
      $("#passwordInput").focus();
    }
  });
})();
