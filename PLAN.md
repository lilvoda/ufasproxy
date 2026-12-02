# Plan: Optimasi Kecepatan, RAM/CPU, dan Efisiensi WAF `ufasproxy`

> **Basis Data & Riset:**
> 1. Telemetry live pasca-deploy `a9b15c9` pada node `ct-1` (`378` akun bersih): `341` valid, `8` OTP, `0` err, **`222` WAF (`58.7%` trigger rate)**, peak `0.82/s`, dengan breakdown stall: **`waf = 5259.3s` (~80% total stall)**, `lookup = 1239.5s`, `proxy = 84.3s`.
> 2. Audit langsung kode aktif: `ufasproxy/old_browser_vpn.py`, `ufasproxy/info.py`, serta referensi lokal (`muse/browser.py`, `muse_archive/http.py`, `E:\Gatau\Dev ID\mtacc_app.18c8814f3aeee9cb1476.js`).
> 3. Deep search repository GitHub publik yang diinspeksi langsung:
>    - **Browser & RAM/CPU/Flags:** `CloakHQ/CloakBrowser`, `urelkdubdqwr/browser-anti-oom`, `techinz/browsers-benchmark`
>    - **Aliyun Captcha 2.0 / WAF Solver & Trajectory:** `kangleyao/slider-captcha-lab`, `black-mouse-sha/aliyun-slider-solve`, `sanhaji182/captcha-solvers-toolkit`, `B00H0O/Aliyun-Solver`
>    - **Hybrid HTTP (`curl_cffi`) + Browser Cookie Replay:** `Sayandeep1013/stealthstack`, `cobaltcub/clearance-replay-lab`, `xiangjianhuan007/crawler-stack`

---

> **Temuan Debug Tier 0 (Live 1-Slot Probe via `143.198.217.135:8080`):**
> - Login Vue menembak `https://accountmtapi.mobilelegends.com/` (bukan `/mpass`). `pad-32000` & `ctx.request.post` langsung ditolak Aliyun (`HTTP 405` / `ECONNRESET`), karena `ssxmod_itna` meng-hook `fetch`/`XHR` di page context -> **CloakBrowser tetap wajib**.
> - A/B test slider Aliyun membuktikan `humanize=True` lolos `VerifyCode: T001` (`9.31s` + auto-resubmit JSON), sedangkan `humanize=False` gagal memicu verifikasi slider -> **`humanize=True` dipertahankan**, fokus optimasi diarahkan ke IPC/CDP, verdict hook `-verify`, flag low-RAM, reuse context WAF, dan `info.py`.

## 1. Akar Masalah Utama Saat Ini (Evidence-Backed)

| Masalah | Bukti di Kode (`old_browser_vpn.py` / `info.py`) | Dampak |
|---|---|---|
| **1. `Network.enable` CDP aktif di setiap tab** | `old_browser_vpn.py:4681-4703` (`ctx.new_cdp_session` + `Network.enable`) | Chromium mengirim ribuan event IPC JSON (`responseReceived`, `loadingFinished`, `loadingFailed`) ke Node driver & Python event loop hanya untuk menghitung `stats['bytes_used']`. |
| **2. `humanize=True` di-enable secara global** | `old_browser_vpn.py:6606,6646` (berbeda dengan `muse/browser.py:3149,3155` yang pakai `humanize=False`) | Berdasarkan `CloakHQ/CloakBrowser` (`cloakbrowser/human/patch.py`, `config.py`, `engine.py`), `humanize=True` membungkus seluruh API Playwright (`mouse`, `keyboard`, `click`, `type`, `fill`), menjalankan Fitts' law `60 Hz` mouse strokes (`mouse_time_base=160ms`), aim/hold delay (`60-200ms`), dan typing delay (`150ms` + typo sim) yang menambah beban CPU Python & latency tanpa dibutuhkan oleh `_vue_js`. |
| **3. Context WAF churn agresif (`ctx_accts >= 4`)** | `old_browser_vpn.py:5407-5418` (`waf_mode = 'rotate' if ... ctx_accts >= 4 ...`) | Setiap satu kali kena slider setelah baru 4 akun (`ACCOUNTS_PER_CTX = 120`), worker menghancurkan seluruh `BrowserContext`, membuang cookie sesi yang sudah hangat, membuat konteks baru, membuka ulang `LOGIN_PAGE`, dan memicu slider awal lagi. |
| **4. Pola drag slider terlalu sintetis (`3` waypoint kaku)** | `old_browser_vpn.py:2227-2239` (3 titik `page.mouse.move` + `sleep(0.06-0.12s)`) | Riset `kangleyao/slider-captcha-lab` & `black-mouse-sha/aliyun-slider-solve` membuktikan Aliyun menilai *velocity curve* + *jitter* + *sampling interval*; kurva linier/sedikit titik mudah memicu `F001` (risk/behavior bot flag) dibanding profil manusia (`minimum-jerk` / burst + Y-drift + micro-pause, pass rate `78.4% -> 90.9%`). |
| **5. Seluruh JS Aliyun di-bypass dari `_STATIC_CACHE`** | `old_browser_vpn.py:4561` mengecualikan `"cf.aliyun"`, `"ynuf.aliapp"`, `"acjs.aliyun"`, `"waf_nc"`, `"awsc"`, `"/sd/"`, `"aeis.alicdn"` | Setiap konteks baru mengunduh ulang bundle JS statis besar melalui tunnel proxy OpenVPN, padahal hanya endpoint dinamis (`/nocaptcha/`, `/verify`, `ynuf`) yang tidak boleh di-cache. |
| **6. Flag Chromium VPS belum optimal + `TWO_TAB` konservatif** | `old_browser_vpn.py:3645-3657` & `5772` | `--disable-renderer-backgrounding`, `--disable-backgrounding-occluded-windows`, `--disable-extensions`, `--disable-translate`, `--mute-audio`, `--js-flags=--max-old-space-size=384` belum aktif pada path CloakBrowser Linux VPS (`browser-anti-oom`). Selain itu `TWO_TAB` dibatasi ketat (`best_n <= 4`), padahal latency terbesar ada di I/O tunggu jaringan. |
| **7. Polling DOM & IPC ganda + double proxy test + timeout lookup** | `old_browser_vpn.py:2389-2395`, `6784`, `info.py:1315-1340` | `_solve_waf_impl` melakukan 2x `page.evaluate` setiap `100ms`; `--vpn-api-url` melakukan `test_proxies()` ulang walau `/lease` sudah `MT-verified`; `info.py` menunggu `2 x 0.45s = 0.9s` dead socket timeout sesudah `10002` pada setiap akun bersih. |
| **8. Masih 100% browser-per-check (`Chromium`)** | `old_browser_vpn.py:3826` (sedangkan `do_fast_http_post` di `3769` dan `muse_archive/http.py` tidak terhubung ke `/mpass`) | Tiap worker butuh ~160–220 MB RAM untuk render SPA Vue per login, padahal pola `stealthstack` / `clearance-replay-lab` / `crawler-stack` memisahkan **clearance minter (browser)** vs **replay worker (`curl_cffi` HTTP / in-page `fetch`)**. |

---

## 2. Roadmap Optimasi Terurut (ROI vs Risiko)

### Tier 0 — Riset Eksperimental 15 Menit: Cek Kelayakan Hybrid `curl_cffi` / In-Page `fetch('/mpass')`
*(Referensi GitHub: `Sayandeep1013/stealthstack`, `cobaltcub/clearance-replay-lab`, `xiangjianhuan007/crawler-stack`, serta `muse/browser.py:1717` & `muse_archive/http.py`)*

Sebelum mengubah arsitektur besar, lakukan **1 script uji cepat (probe only, tidak mengubah produksi)** melalui 1 proxy ter-lease ke `https://mtpassapi.mobilelegends.com/mpass` dan `https://accountmtapi.mobilelegends.com/`:
1. **Uji Mode A — Browser Cookie Harvest -> `curl_cffi` Replay (`clearance-replay-lab` pattern):**
   - Buka `LOGIN_PAGE` 1x via CloakBrowser melalui proxy sticky -> selesaikan slider -> ambil seluruh cookie (`acw_tc`, `acw_sc__v2`, `tfstk`, dll.) + `User-Agent`.
   - Kirim `POST /mpass` (atau payload `accountmtapi` dengan/tanpa `T5-pad-32000`) lewat `curl_cffi.AsyncSession(impersonate="chrome...")` memakai proxy & UA yang sama persis.
   - **Ukur:** berapa banyak request berturut-turut yang tembus HTTP 200 JSON sebelum kena `405` / token `bx-ua` / `uab` kedaluwarsa.
2. **Uji Mode B — Direct In-Page `fetch()` ke `/mpass` (jika Mode A ditolak Aliyun karena signed header/token JS dinamis per-request):**
   - Jika `mtacc_app.*.js` menyisipkan token AWSC/baxia per-XHR di `window`, test memanggil fungsi axios/request atau `fetch('/mpass')` langsung di `page.evaluate` tanpa mutasi DOM form Vue + tanpa listener `on_req`/`on_resp`.

> **Kriteria Lanjut:** Jika Mode A bertahan `>= 10–20` check per clearance cookie, **arsitektur Hybrid HTTP (`1-2 browser minter` + `16-32 curl_cffi worker` @ <150MB RAM total)** menjadi upgrade tercepat (`5x–15x acc/s`). Jika Mode A langsung `405` pada request ke-1/2 karena AWSC per-XHR, tetap pakai **Tier 1–3** pada CloakBrowser (+ uji Mode B).

---

### Tier 1 — Quick Wins CPU, RAM & IPC (Risiko Rendah, Dampak Langsung)

1. **Hapus CDP `Network.enable` default di `_attach_page` (`old_browser_vpn.py:4680-4703`)**
   - Jadikan `Network.enable` opsional (`--track-bytes` / `UFAS_TRACK_BYTES=1`). Secara default, hentikan pembuatan `ctx.new_cdp_session(p)` + `Network.enable` pada setiap tab.
   - Estimasi hemat: menurunkan overhead CPU/IPC Chromium + asyncio secara signifikan pada `8–16` worker (`16–32` tab).

2. **Matikan `humanize=True` global (`old_browser_vpn.py:6606,6646` -> `humanize=False`)**
   - Sesuai `muse/browser.py` dan audit kode `CloakBrowser`: matikan `humanize=True` di `launch_async(...)` agar tidak terjadi overhead monkey-patch & Python 60Hz cursor wrapper pada setiap aksi Playwright.
   - Untuk slider Aliyun, gunakan injeksi trajectory ringan langsung (lihat Tier 2 #1).

3. **Tambahkan Chromium Low-RAM / Anti-Throttle Flags (`_bg_kill_args`, `old_browser_vpn.py:3645-3657`)**
   *(Referensi: `urelkdubdqwr/browser-anti-oom/docs/chromium-flags.md` & `techinz/browsers-benchmark`)*
   - Tambahkan pada semua platform (bukan hanya Termux):
     - `--no-first-run`, `--no-default-browser-check`, `--mute-audio`
     - `--disable-extensions`, `--disable-translate`, `--disable-sync`, `--disable-background-networking`
     - `--disable-backgrounding-occluded-windows`, `--disable-renderer-backgrounding` *(mencegah tab 2 / background context di-throttle OS headless)*
     - `--disable-features=OverscrollHistoryNavigation,Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider`
     - `--js-flags=--max-old-space-size=384` *(membatasi kebocoran V8 heap per renderer di VPS RAM kecil 2–4GB)*
   - **Yang di-A/B test dulu sebelum permanen:**
     - `--disable-gpu --disable-software-rasterizer` dan `--fingerprint-noise=false` (dipakai di `browsers-benchmark/engines/playwright/cloakbrowser_engine.py`): uji apakah mengurangi CPU tanpa menaikkan rate `F001` pada Aliyun Canvas/WebGL.
   - **Yang sengaja TIDAK dipakai:** `--renderer-process-limit=2` pada arsitektur 1 browser multi-worker (akan memaksa banyak konteks berebut 2 renderer dan membuat V8 bottleneck).

4. **Gabungkan Polling DOM `_solve_waf_impl` & Kurangi IPC (`old_browser_vpn.py:2357-2408`)**
   - Gabung `_SLIDER_VISIBLE_JS` dan pengecekan `'Verification failed'` menjadi **1 call `page.evaluate`** per iterasi (dari 2x IPC menjadi 1x IPC), dan ubah polling awal dari `0.2s` fix menjadi adaptive `0.06s -> 0.12s -> 0.2s`.
   - Untuk `_ROUTE_RE` & `_route_filter`: pisahkan host blokir cepat tanpa `route.fetch()` untuk URL non-cacheable.

5. **Skip Redundant Proxy Ping Saat Pakai Gateway `--vpn-api-url` (`old_browser_vpn.py:6784`)**
   - Saat `--vpn-api-url` aktif, `server.py /lease` sudah mengembalikan proxy berstatus `MT-verified` (`6742`). Tambahkan flag/default trust-leased-proxies (hanya re-probe jika `--retest-proxies` diminta atau pool kosong) -> memangkas startup lag `3–10 detik` per wave/start.

---

### Tier 2 — Efisiensi WAF Aliyun (Menyerang Penyebab 80% Stall: `5259s`)

1. **Upgrade `_human_drag` ke Trajectory `Minimum-Jerk + AR(1) Timing` (`old_browser_vpn.py:2224-2239`)**
   *(Referensi: `kangleyao/slider-captcha-lab/human_track.py`, `black-mouse-sha/aliyun-slider-solve/SKILL.md`, `sanhaji182/captcha-solvers-toolkit/capsolver/src/capsolver/drag.py`)*
   - Ganti 3 waypoint kaku (`mouse.move` + `sleep(0.06-0.12s)`) menjadi profil kinematik manusia (~25–45 frame event via CDP `Input.dispatchMouseEvent` atau raw mouse tanpa wrapper `humanize=True`):
     - Akselerasi halus `smooth5(u) = 10u³ - 15u⁴ + 6u⁵` / ease-out dengan puncak kecepatan alami & tail perlambatan,
     - Y-drift sinusoidal rendah (`sin(pi * u)`) + slight overshoot opsional + koreksi akhir,
     - Jitter interval `dt` realistis (campuran `4–12ms` + 1–2 jeda mikro `35–90ms`), total durasi ~`0.55–1.05s`.
   - **A/B Test Target:** menurunkan rate `F001` & percobaan ulang slider kedua (`mult=0.96`), serta mencegah status `_hard_waf` palsu.

2. **Longgarkan Pemicu Destruktif `waf_mode = 'rotate'` (`old_browser_vpn.py:5407-5418`)**
   - Saat ini `ctx_accts >= 4` memaksa destroy context + rotasi proxy pada **1x WAF**, padahal `ACCOUNTS_PER_CTX = 120` dan di VPN gateway (`proton` cap `28`), rotasi berlebih justru memicu cooldown/antrean slot dan pemuatan ulang `LOGIN_PAGE`.
   - Ubah strategi bertingkat:
     - WAF ke-1 pada konteks sehat -> coba **`solve_waf` in-place** atau **`waf_refresh`** terlebih dahulu (hanya `rotate` jika `_hard_waf`, `waf_in_ctx >= 2–3` dalam jendela pendek, atau `_acct_retries[k_id] >= 2`).
     - Jangan naikkan `_PROXY_FAILS[pk]` hanya karena `ctx_accts >= 3` jika slider berhasil di-solve (`solve_waf == True`); penalti proxy hanya untuk `405 hard`, `timeout`, `407`, atau gagal slider beruntun.

3. **Pisahkan Static CDN Aliyun dari Dynamic Challenge di `_STATIC_CACHE` (`old_browser_vpn.py:4561`)**
   - Izinkan caching RAM untuk file versi/statis `.js`/`.css` CDN Aliyun (mis. path immutable `*.alicdn.com/*.js` seperti bundle UI/AWSC statis jika header `cache-control` / nama file ber-hash atau versi statis tidak membawa token sesi), sambil **tetap bypass cache** untuk seluruh endpoint dinamis (`cf.aliyun.com`, `ynuf.aliapp.org`, `/nocaptcha/`, `/verify`, `mpass`, `accountmtapi`).
   - Dampak: mengurangi konsumsi kuota/bandwidth tunnel VPN saat `new_context()` atau `waf_refresh`. *(Harus diuji di 20–50 akun live untuk memastikan 0 token stale / peningkatan WAF.)*

4. **Aktifkan `browser_proxy_mode` Pre-Warming / Idle Tab Replacement**
   - Ketika `ctx_accts` mendekati `ACCOUNTS_PER_CTX` (mis. `>= 100`) atau sebelum rotasi proaktif, siapkan tab/konteks pengganti atau bersihkan state Vue tanpa menutup konteks terlalu dini.

---

### Tier 3 — Concurrency, Lookup, & Skala Multi-Node (`2-Tab` + `info.py`)

1. **Tinjau Ulang Threshold `TWO_TAB` (`old_browser_vpn.py:5772`)**
   - Setelah `Network.enable` dan `humanize=True` dimatikan (CPU turun drastis), beban utama worker bukan JS compute melainkan **waiting network RTT proxy + Moonton `/mpass` (`1–4s`)**.
   - Jika hasil benchmark pasca-Tier-1 menunjukkan `t1_js` & CPU usage rendah, longgarkan syarat `two_t` (misal aktif untuk `best_n <= 8` dengan RAM memadai) sehingga 1 konteks (~180 MB RAM) melayani **2 stream login paralel**, menggandakan concurrency efektif tanpa menggandakan RAM konteks Chromium.
   - Opsional uji **2 Chromium process sharding** (`2 x N/2 contexts`) khusus node `>= 4 vCPU` apabila single Playwright Node/Chromium browser process menjadi bottleneck IPC.

2. **Pangkas Dead Socket Timeout di `info.py` (`info.py:1308-1340`)**
   - Setelah menerima `cmd == 10002` di `_check_account_ban`, saat ini `info.py` menunggu `post_to >= 2` kali `_recv_max_to = 0.45s` (`0.90s` wait kosong per akun bersih `VALID`).
   - Kurangi menjadi `conn._recv_max_to = 0.30` setelah `10002` dengan `post_to >= 1` (atau deteksi langsung respons `10101` / idle window `0.35s`) setelah verifikasi bahwa paket `20001` ban selalu dikirim server langsung dalam batch yang sama dengan `10002` (~50–150ms). Hemat ~`0.55s` thread/socket wait per `VALID` hit.

3. **Batch/Throttle `print_progress` & `_flush_status_json` (`old_browser_vpn.py:1155, 6507`)**
   - Pastikan write disk `status.json` hanya berjalan periodik (mis. tiap >= `1.0–2.0s`) alih-alih blocking disk write setiap hasil, agar event loop tetap non-blocking saat throughput naik.

---

## 3. Rencana Eksekusi & Verifikasi Bertahap

1. **Eksperimen Tier 0 (Read-only probe):** Jalankan 1 script probe di salah satu VPS (atau via 1 proxy lease) untuk menguji replay cookie browser `LOGIN_PAGE` via `curl_cffi` ke `mtpassapi.mobilelegends.com/mpass` -> putuskan jalur arsitektur (`Hybrid HTTP` vs `Optimized Browser`).
2. **Implementasi Tier 1 + Tier 2 (batch terukur):** Terapkan flag ringan, nonaktifkan `Network.enable` default + `humanize=False`, upgrade `_human_drag` + gabung polling JS WAF + longgarkan `waf_mode = 'rotate'`.
3. **Verifikasi Otomatis & Live A/B Test:**
   - Unit test lokal & server: `pytest -q`, `python old_browser_vpn.py --selftest`, `python server.py --selftest`.
   - Canary run `100–200` akun di 1 VPS (`ct-1`): bandingkan langsung metrik sebelum vs sesudah pada `stalls['waf']`, `waf / checked (%)`, peak `acc/s`, CPU%, dan RSS RAM per node.
4. **Lanjut Tier 3 (`TWO_TAB` + `info.py` + opsional Hybrid HTTP worker pool)** berdasarkan hasil canary `ct-1`.
