using System.Globalization;
using System.Net;
using System.Text.Json;
using LanVaultDrop.Core;

namespace LanVaultDrop.Server;

/// <summary>
/// Self-contained, offline mobile-first dark Web UI templates for drop decryption and PC upload.
/// </summary>
internal static class WebUiTemplates
{
    private const string SharedStyles = """
        :root {
            --bg: #070b14;
            --surface: #111827;
            --surface-2: #182235;
            --border: #243047;
            --text: #f3f6fc;
            --muted: #94a3b8;
            --accent: #10b981;
            --accent-hover: #059669;
            --accent-soft: rgba(16, 185, 129, 0.14);
            --warn: #f59e0b;
            --warn-soft: rgba(245, 158, 11, 0.14);
            --danger: #ef4444;
            --danger-soft: rgba(239, 68, 68, 0.14);
            --radius: 16px;
        }
        * { box-sizing: border-box; }
        html, body {
            margin: 0;
            padding: 0;
            min-height: 100%;
            background: radial-gradient(circle at top, #122038 0%, var(--bg) 55%);
            color: var(--text);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
            -webkit-font-smoothing: antialiased;
        }
        .wrap {
            max-width: 520px;
            margin: 0 auto;
            padding: 20px 16px 40px;
        }
        .topbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 18px;
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 10px;
            font-weight: 700;
            letter-spacing: -0.02em;
            font-size: 1.05rem;
        }
        .brand-mark {
            width: 34px;
            height: 34px;
            border-radius: 10px;
            background: linear-gradient(135deg, #10b981, #0ea5e9);
            display: grid;
            place-items: center;
            color: #04131c;
            font-weight: 800;
            font-size: 0.9rem;
            box-shadow: 0 6px 20px rgba(16, 185, 129, 0.25);
        }
        .pill {
            font-size: 0.72rem;
            font-weight: 600;
            padding: 5px 10px;
            border-radius: 999px;
            border: 1px solid var(--border);
            background: rgba(17, 24, 39, 0.85);
            color: var(--muted);
            white-space: nowrap;
        }
        .pill.ok { color: #34d399; border-color: rgba(16, 185, 129, 0.35); background: var(--accent-soft); }
        .pill.warn { color: #fbbf24; border-color: rgba(245, 158, 11, 0.35); background: var(--warn-soft); }
        .pill.danger { color: #f87171; border-color: rgba(239, 68, 68, 0.35); background: var(--danger-soft); }
        .card {
            background: rgba(17, 24, 39, 0.92);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 20px;
            box-shadow: 0 20px 45px rgba(0, 0, 0, 0.42);
            backdrop-filter: blur(10px);
        }
        h1 {
            margin: 0 0 6px;
            font-size: 1.25rem;
            letter-spacing: -0.02em;
            word-break: break-word;
        }
        .subtitle {
            margin: 0 0 18px;
            color: var(--muted);
            font-size: 0.9rem;
            line-height: 1.45;
        }
        .meta-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 10px;
            margin-bottom: 18px;
        }
        .meta-box {
            background: var(--surface-2);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 10px 12px;
        }
        .meta-label {
            font-size: 0.7rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: var(--muted);
            margin-bottom: 4px;
        }
        .meta-value {
            font-size: 0.92rem;
            font-weight: 600;
            color: var(--text);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
        label.field-label {
            display: block;
            font-size: 0.82rem;
            font-weight: 600;
            color: var(--muted);
            margin-bottom: 8px;
        }
        .pin-input {
            width: 100%;
            background: #0a101d;
            border: 1.5px solid var(--border);
            border-radius: 12px;
            color: var(--text);
            font-size: 1.55rem;
            font-weight: 700;
            letter-spacing: 0.35em;
            text-align: center;
            padding: 14px 16px;
            outline: none;
            transition: border-color 0.15s ease, box-shadow 0.15s ease;
        }
        .pin-input:focus {
            border-color: var(--accent);
            box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.2);
        }
        .btn {
            width: 100%;
            margin-top: 14px;
            padding: 14px 18px;
            border: none;
            border-radius: 12px;
            background: var(--accent);
            color: #03150e;
            font-weight: 700;
            font-size: 0.98rem;
            cursor: pointer;
            transition: transform 0.08s ease, background 0.15s ease, opacity 0.15s ease;
        }
        .btn:hover:not(:disabled) { background: var(--accent-hover); }
        .btn:active:not(:disabled) { transform: scale(0.99); }
        .btn:disabled { opacity: 0.5; cursor: not-allowed; }
        .btn-secondary {
            background: var(--surface-2);
            color: var(--text);
            border: 1px solid var(--border);
        }
        .btn-secondary:hover:not(:disabled) { background: #202d45; }
        .alert {
            margin-top: 14px;
            padding: 12px 14px;
            border-radius: 12px;
            font-size: 0.88rem;
            line-height: 1.45;
            display: none;
        }
        .alert.show { display: block; }
        .alert.error { background: var(--danger-soft); border: 1px solid rgba(239, 68, 68, 0.35); color: #fecaca; }
        .alert.success { background: var(--accent-soft); border: 1px solid rgba(16, 185, 129, 0.35); color: #a7f3d0; }
        .alert.warn { background: var(--warn-soft); border: 1px solid rgba(245, 158, 11, 0.35); color: #fde68a; }
        .note-box {
            margin-top: 16px;
            display: none;
        }
        .note-box.show { display: block; }
        .note-content {
            width: 100%;
            min-height: 130px;
            background: #0a101d;
            border: 1px solid var(--border);
            border-radius: 12px;
            color: var(--text);
            padding: 14px;
            font-size: 0.95rem;
            line-height: 1.5;
            white-space: pre-wrap;
            word-break: break-word;
            resize: vertical;
        }
        .tabs {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 8px;
            margin-bottom: 16px;
            background: #0a101d;
            padding: 5px;
            border-radius: 12px;
            border: 1px solid var(--border);
        }
        .tab-btn {
            padding: 10px 12px;
            border: none;
            border-radius: 9px;
            background: transparent;
            color: var(--muted);
            font-weight: 600;
            font-size: 0.88rem;
            cursor: pointer;
        }
        .tab-btn.active {
            background: var(--surface-2);
            color: var(--text);
        }
        .dropzone {
            border: 2px dashed var(--border);
            border-radius: 14px;
            padding: 26px 16px;
            text-align: center;
            background: #0a101d;
            cursor: pointer;
            transition: border-color 0.15s ease, background 0.15s ease;
        }
        .dropzone.drag { border-color: var(--accent); background: rgba(16, 185, 129, 0.08); }
        .dropzone input { display: none; }
        .progress-track {
            width: 100%;
            height: 8px;
            background: #0a101d;
            border-radius: 999px;
            overflow: hidden;
            margin-top: 12px;
            display: none;
        }
        .progress-track.show { display: block; }
        .progress-bar {
            height: 100%;
            width: 0%;
            background: linear-gradient(90deg, #10b981, #38bdf8);
            transition: width 0.12s linear;
        }
        details.qr-panel {
            margin-top: 16px;
            background: rgba(17, 24, 39, 0.72);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 12px 16px;
        }
        details.qr-panel summary {
            cursor: pointer;
            font-size: 0.86rem;
            font-weight: 600;
            color: var(--muted);
            user-select: none;
        }
        .qr-frame {
            margin-top: 14px;
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 10px;
        }
        .qr-frame svg {
            width: 196px;
            height: 196px;
            border-radius: 12px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.35);
        }
        .history-list {
            margin-top: 16px;
            display: flex;
            flex-direction: column;
            gap: 8px;
        }
        .history-item {
            background: var(--surface-2);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 10px 12px;
            font-size: 0.84rem;
        }
        .footer {
            margin-top: 18px;
            text-align: center;
            color: var(--muted);
            font-size: 0.75rem;
        }
        .nav-link {
            display: inline-block;
            margin-top: 12px;
            color: #34d399;
            text-decoration: none;
            font-size: 0.84rem;
            font-weight: 600;
        }
        """;

    public static string RenderDropPage(DropMetadata meta, string shareUrl, string qrSvg, bool allowReceiveTab)
    {
        string safeFileName = WebUtility.HtmlEncode(meta.FileName);
        string safeId = WebUtility.HtmlEncode(meta.Id);
        string safeUrl = WebUtility.HtmlEncode(shareUrl);
        string shortSha = meta.Sha256Hex.Length >= 16 ? meta.Sha256Hex[..16] + "..." : meta.Sha256Hex;
        string kindLabel = meta.Kind == DropKind.Note ? "Encrypted Note" : "Encrypted File";
        string buttonLabel = meta.Kind == DropKind.Note ? "Decrypt & Reveal Note" : "Decrypt & Download File";
        string sizeLabel = FormatBytes(meta.OriginalSizeBytes);
        string quotaLabel = meta.MaxDownloads == 1
            ? "Burn after 1st read"
            : meta.MaxDownloads == 0
                ? "Unlimited until TTL"
                : $"{meta.RemainingDownloads} of {meta.MaxDownloads} left";

        string statusPill = meta.Status switch
        {
            DropStatus.Active => "<span id=\"statusPill\" class=\"pill ok\">Encrypted · Ready</span>",
            DropStatus.Burned => "<span id=\"statusPill\" class=\"pill danger\">Burned</span>",
            _ => "<span id=\"statusPill\" class=\"pill warn\">Expired</span>",
        };

        string receiveSwitch = allowReceiveTab
            ? "<div style=\"text-align:center;\"><a class=\"nav-link\" href=\"/receive\">Need to send a file back to this PC? Open Upload Vault &rarr;</a></div>"
            : string.Empty;

        string jsonId = JsonSerializer.Serialize(meta.Id);
        string jsonKind = JsonSerializer.Serialize(meta.Kind.ToString().ToLowerInvariant());
        string jsonFileName = JsonSerializer.Serialize(meta.FileName);
        string jsonExpiresAt = JsonSerializer.Serialize(meta.ExpiresAtUtc.ToString("O"));
        string jsonStatus = JsonSerializer.Serialize(meta.Status.ToString().ToLowerInvariant());

        return $$"""
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <title>LAN Vault Drop — {{safeFileName}}</title>
            <style>{{SharedStyles}}</style>
        </head>
        <body>
            <div class="wrap">
                <div class="topbar">
                    <div class="brand">
                        <div class="brand-mark">LV</div>
                        <span>LAN Vault Drop</span>
                    </div>
                    {{statusPill}}
                </div>

                <div class="card">
                    <h1>{{safeFileName}}</h1>
                    <p class="subtitle">{{kindLabel}} sealed with AES-256-GCM + PBKDF2-SHA256. Enter the PIN displayed on the sender's screen to decrypt.</p>

                    <div class="meta-grid">
                        <div class="meta-box">
                            <div class="meta-label">Size</div>
                            <div class="meta-value">{{WebUtility.HtmlEncode(sizeLabel)}}</div>
                        </div>
                        <div class="meta-box">
                            <div class="meta-label">Expires In</div>
                            <div id="ttlValue" class="meta-value mono">--:--</div>
                        </div>
                        <div class="meta-box">
                            <div class="meta-label">Access Policy</div>
                            <div id="quotaValue" class="meta-value">{{WebUtility.HtmlEncode(quotaLabel)}}</div>
                        </div>
                        <div class="meta-box">
                            <div class="meta-label">SHA-256</div>
                            <div class="meta-value mono" title="{{WebUtility.HtmlEncode(meta.Sha256Hex)}}">{{WebUtility.HtmlEncode(shortSha)}}</div>
                        </div>
                    </div>

                    <div class="alert show warn" style="margin-bottom:14px;">
                        <strong>Storage:</strong> encrypted with AES-256-GCM.<br/>
                        <strong>Transport:</strong> local HTTP without TLS (trusted LAN only).
                    </div>

                    <form id="unlockForm" autocomplete="off">
                        <label class="field-label" for="pinInput">Vault PIN</label>
                        <input id="pinInput" class="pin-input mono" type="password" inputmode="numeric" placeholder="••••••" maxlength="32" required autofocus />
                        <button id="unlockBtn" class="btn" type="submit">{{buttonLabel}}</button>
                    </form>

                    <div id="alertBox" class="alert" role="status"></div>

                    <div id="noteBox" class="note-box">
                        <label class="field-label" for="noteContent">Decrypted Secret Note</label>
                        <textarea id="noteContent" class="note-content mono" readonly></textarea>
                        <button id="copyBtn" class="btn btn-secondary" type="button">Copy to Clipboard</button>
                    </div>
                </div>

                {{receiveSwitch}}

                <details class="qr-panel">
                    <summary>Show QR Code for another device</summary>
                    <div class="qr-frame">
                        {{qrSvg}}
                        <div class="mono" style="font-size:0.76rem;color:var(--muted);word-break:break-all;text-align:center;">{{safeUrl}}</div>
                    </div>
                </details>

                <div class="footer">Drop ID <span class="mono">{{safeId}}</span> · Local Wi-Fi Transfer · Zero Cloud Storage</div>
            </div>

            <script>
            (function () {
                const dropId = {{jsonId}};
                const dropKind = {{jsonKind}};
                const fallbackName = {{jsonFileName}};
                const expiresAt = new Date({{jsonExpiresAt}}).getTime();
                let currentStatus = {{jsonStatus}};

                const form = document.getElementById('unlockForm');
                const pinInput = document.getElementById('pinInput');
                const unlockBtn = document.getElementById('unlockBtn');
                const alertBox = document.getElementById('alertBox');
                const ttlValue = document.getElementById('ttlValue');
                const quotaValue = document.getElementById('quotaValue');
                const statusPill = document.getElementById('statusPill');
                const noteBox = document.getElementById('noteBox');
                const noteContent = document.getElementById('noteContent');
                const copyBtn = document.getElementById('copyBtn');

                function showAlert(kind, msg) {
                    alertBox.className = 'alert show ' + kind;
                    alertBox.textContent = msg;
                }

                function setClosedState(label, pillClass) {
                    statusPill.textContent = label;
                    statusPill.className = 'pill ' + pillClass;
                    pinInput.disabled = true;
                    unlockBtn.disabled = true;
                }

                function tickTtl() {
                    if (currentStatus !== 'active') {
                        ttlValue.textContent = currentStatus === 'burned' ? 'Burned' : 'Expired';
                        return;
                    }
                    const diffSec = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
                    if (diffSec <= 0) {
                        currentStatus = 'expired';
                        ttlValue.textContent = '00:00';
                        setClosedState('Expired', 'warn');
                        showAlert('warn', 'This drop has expired and its ciphertext was wiped from memory.');
                        return;
                    }
                    const mins = String(Math.floor(diffSec / 60)).padStart(2, '0');
                    const secs = String(diffSec % 60).padStart(2, '0');
                    ttlValue.textContent = mins + ':' + secs;
                }

                if (currentStatus !== 'active') {
                    setClosedState(currentStatus === 'burned' ? 'Burned' : 'Expired', currentStatus === 'burned' ? 'danger' : 'warn');
                    showAlert('warn', currentStatus === 'burned'
                        ? 'This drop was already unlocked and burned.'
                        : 'This drop has expired.');
                }
                tickTtl();
                setInterval(tickTtl, 1000);

                form.addEventListener('submit', async function (e) {
                    e.preventDefault();
                    const pin = pinInput.value.trim();
                    if (!pin) return;

                    unlockBtn.disabled = true;
                    const originalText = unlockBtn.textContent;
                    unlockBtn.textContent = 'Deriving key & decrypting...';
                    alertBox.className = 'alert';

                    try {
                        const res = await fetch('/api/drops/' + encodeURIComponent(dropId) + '/unlock', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ pin: pin })
                        });

                        if (!res.ok) {
                            let errMsg = 'Decryption failed (HTTP ' + res.status + ').';
                            try {
                                const errData = await res.json();
                                if (errData && errData.error) errMsg = errData.error;
                            } catch (_) {}

                            if (res.status === 410) {
                                currentStatus = 'burned';
                                setClosedState('Unavailable', 'danger');
                            }
                            showAlert(res.status === 429 ? 'warn' : 'error', errMsg);
                            pinInput.select();
                            return;
                        }

                        if (dropKind === 'note') {
                            const data = await res.json();
                            noteContent.value = data.note || '';
                            noteBox.classList.add('show');
                            if (data.burned) {
                                currentStatus = 'burned';
                                quotaValue.textContent = '0 left (burned)';
                                setClosedState('Burned after read', 'danger');
                                showAlert('success', 'Note decrypted & verified (SHA-256). Encrypted copy on sender PC was destroyed.');
                            } else {
                                if (data.remainingDownloads !== null && data.remainingDownloads !== undefined) {
                                    quotaValue.textContent = data.remainingDownloads + ' left';
                                }
                                showAlert('success', 'Note decrypted and verified (SHA-256).');
                            }
                        } else {
                            const blob = await res.blob();
                            const burned = res.headers.get('X-Drop-Burned') === 'true';
                            const remaining = res.headers.get('X-Remaining-Downloads');
                            const url = URL.createObjectURL(blob);
                            const link = document.createElement('a');
                            link.href = url;
                            link.download = fallbackName;
                            document.body.appendChild(link);
                            link.click();
                            link.remove();
                            setTimeout(() => URL.revokeObjectURL(url), 10000);

                            if (burned) {
                                currentStatus = 'burned';
                                quotaValue.textContent = '0 left (burned)';
                                setClosedState('Burned after read', 'danger');
                                showAlert('success', 'File decrypted & download started. Sender memory was wiped (burn-after-read).');
                            } else {
                                if (remaining !== null && remaining !== '') {
                                    quotaValue.textContent = remaining + ' left';
                                }
                                showAlert('success', 'File decrypted & download started.');
                            }
                        }
                    } catch (err) {
                        showAlert('error', 'Network error while contacting LAN Vault server.');
                    } finally {
                        unlockBtn.textContent = originalText;
                        if (currentStatus === 'active') {
                            unlockBtn.disabled = false;
                        }
                    }
                });

                copyBtn.addEventListener('click', async function () {
                    const text = noteContent.value;
                    try {
                        if (navigator.clipboard && window.isSecureContext) {
                            await navigator.clipboard.writeText(text);
                        } else {
                            noteContent.focus();
                            noteContent.select();
                            document.execCommand('copy');
                        }
                        copyBtn.textContent = 'Copied!';
                        setTimeout(() => { copyBtn.textContent = 'Copy to Clipboard'; }, 1800);
                    } catch (_) {
                        copyBtn.textContent = 'Select & copy manually';
                    }
                });
            })();
            </script>
        </body>
        </html>
        """;
    }

    public static string RenderReceivePage(string shareUrl, string qrSvg, bool encryptAtRest)
    {
        string safeUrl = WebUtility.HtmlEncode(shareUrl);
        string storageHint = encryptAtRest
            ? "Files saved as AES-256-GCM .lvdrop envelopes on PC"
            : "PIN-authenticated transfer directly to PC folder";

        return $$"""
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <title>LAN Vault Drop — Send to PC</title>
            <style>{{SharedStyles}}</style>
        </head>
        <body>
            <div class="wrap">
                <div class="topbar">
                    <div class="brand">
                        <div class="brand-mark">LV</div>
                        <span>LAN Vault Drop</span>
                    </div>
                    <span class="pill ok">Receive Vault</span>
                </div>

                <div class="card">
                    <h1>Send to PC</h1>
                    <p class="subtitle">{{WebUtility.HtmlEncode(storageHint)}}. Enter the PIN shown on the PC terminal.</p>

                    <div class="tabs">
                        <button id="tabFile" class="tab-btn active" type="button">Upload File</button>
                        <button id="tabNote" class="tab-btn" type="button">Send Note</button>
                    </div>

                    <form id="uploadForm" autocomplete="off">
                        <div class="alert show warn" style="margin-bottom:14px;">
                            <strong>Storage:</strong> encrypted with AES-256-GCM.<br/>
                            <strong>Transport:</strong> local HTTP without TLS (trusted LAN only).
                        </div>

                        <label class="field-label" for="pinInput">Vault PIN</label>
                        <input id="pinInput" class="pin-input mono" type="password" inputmode="numeric" placeholder="••••••" maxlength="32" required />

                        <div id="fileSection" style="margin-top:16px;">
                            <label id="dropZone" class="dropzone" for="fileInput">
                                <input id="fileInput" type="file" />
                                <div id="fileLabel" style="font-weight:600;margin-bottom:4px;">Tap to select a photo, video, or file</div>
                                <div id="fileHint" style="font-size:0.8rem;color:var(--muted);">Or drag &amp; drop here</div>
                            </label>
                        </div>

                        <div id="noteSection" style="margin-top:16px;display:none;">
                            <label class="field-label" for="noteInput">Clipboard Text / Note</label>
                            <textarea id="noteInput" class="note-content" placeholder="Paste links, snippets, or notes..."></textarea>
                        </div>

                        <div id="progressTrack" class="progress-track">
                            <div id="progressBar" class="progress-bar"></div>
                        </div>

                        <button id="sendBtn" class="btn" type="submit">Send to PC</button>
                    </form>

                    <div id="alertBox" class="alert" role="status"></div>
                    <div id="historyList" class="history-list"></div>
                </div>

                <details class="qr-panel">
                    <summary>Show QR Code for this Upload Vault</summary>
                    <div class="qr-frame">
                        {{qrSvg}}
                        <div class="mono" style="font-size:0.76rem;color:var(--muted);word-break:break-all;text-align:center;">{{safeUrl}}</div>
                    </div>
                </details>

                <div class="footer">LAN Vault Drop v1.0.0 · Local Wi-Fi Transfer · Zero Cloud Storage</div>
            </div>

            <script>
            (function () {
                let mode = 'file';
                const tabFile = document.getElementById('tabFile');
                const tabNote = document.getElementById('tabNote');
                const fileSection = document.getElementById('fileSection');
                const noteSection = document.getElementById('noteSection');
                const dropZone = document.getElementById('dropZone');
                const fileInput = document.getElementById('fileInput');
                const fileLabel = document.getElementById('fileLabel');
                const fileHint = document.getElementById('fileHint');
                const noteInput = document.getElementById('noteInput');
                const pinInput = document.getElementById('pinInput');
                const sendBtn = document.getElementById('sendBtn');
                const alertBox = document.getElementById('alertBox');
                const progressTrack = document.getElementById('progressTrack');
                const progressBar = document.getElementById('progressBar');
                const historyList = document.getElementById('historyList');
                const form = document.getElementById('uploadForm');

                function showAlert(kind, msg) {
                    alertBox.className = 'alert show ' + kind;
                    alertBox.textContent = msg;
                }

                function setMode(next) {
                    mode = next;
                    tabFile.classList.toggle('active', mode === 'file');
                    tabNote.classList.toggle('active', mode === 'note');
                    fileSection.style.display = mode === 'file' ? 'block' : 'none';
                    noteSection.style.display = mode === 'note' ? 'block' : 'none';
                }

                tabFile.addEventListener('click', () => setMode('file'));
                tabNote.addEventListener('click', () => setMode('note'));

                fileInput.addEventListener('change', () => {
                    if (fileInput.files && fileInput.files[0]) {
                        const f = fileInput.files[0];
                        fileLabel.textContent = f.name;
                        fileHint.textContent = (f.size / 1024).toFixed(1) + ' KB selected';
                    }
                });

                dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('drag'); });
                dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag'));
                dropZone.addEventListener('drop', (e) => {
                    e.preventDefault();
                    dropZone.classList.remove('drag');
                    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                        fileInput.files = e.dataTransfer.files;
                        const f = e.dataTransfer.files[0];
                        fileLabel.textContent = f.name;
                        fileHint.textContent = (f.size / 1024).toFixed(1) + ' KB selected';
                    }
                });

                form.addEventListener('submit', function (e) {
                    e.preventDefault();
                    const pin = pinInput.value.trim();
                    if (!pin) {
                        showAlert('error', 'Please enter the PIN.');
                        return;
                    }

                    const fd = new FormData();
                    fd.append('pin', pin);

                    if (mode === 'file') {
                        if (!fileInput.files || !fileInput.files[0]) {
                            showAlert('error', 'Please choose a file first.');
                            return;
                        }
                        fd.append('file', fileInput.files[0]);
                    } else {
                        const text = noteInput.value;
                        if (!text.trim()) {
                            showAlert('error', 'Please enter a note to send.');
                            return;
                        }
                        fd.append('note', text);
                    }

                    sendBtn.disabled = true;
                    sendBtn.textContent = 'Transferring...';
                    progressTrack.classList.add('show');
                    progressBar.style.width = '5%';
                    alertBox.className = 'alert';

                    const xhr = new XMLHttpRequest();
                    xhr.open('POST', '/api/receive/upload');
                    xhr.upload.onprogress = function (ev) {
                        if (ev.lengthComputable) {
                            const pct = Math.min(100, Math.round((ev.loaded / ev.total) * 100));
                            progressBar.style.width = pct + '%';
                        }
                    };
                    xhr.onload = function () {
                        sendBtn.disabled = false;
                        sendBtn.textContent = 'Send to PC';
                        progressTrack.classList.remove('show');
                        progressBar.style.width = '0%';

                        let payload = null;
                        try { payload = JSON.parse(xhr.responseText); } catch (_) {}

                        if (xhr.status >= 200 && xhr.status < 300 && payload) {
                            showAlert('success', 'Delivered to PC as ' + payload.savedFileName);
                            const item = document.createElement('div');
                            item.className = 'history-item';
                            item.innerHTML = '<strong></strong><div class="mono" style="color:var(--muted);font-size:0.75rem;margin-top:4px;"></div>';
                            item.querySelector('strong').textContent = payload.savedFileName + ' (' + payload.sizeBytes + ' bytes)';
                            item.querySelector('div').textContent = 'SHA-256: ' + payload.sha256.slice(0, 24) + '...';
                            historyList.prepend(item);

                            if (mode === 'file') {
                                fileInput.value = '';
                                fileLabel.textContent = 'Tap to select a photo, video, or file';
                                fileHint.textContent = 'Or drag & drop here';
                            } else {
                                noteInput.value = '';
                            }
                        } else {
                            const errMsg = (payload && payload.error) ? payload.error : ('Upload failed (HTTP ' + xhr.status + ')');
                            showAlert(xhr.status === 429 ? 'warn' : 'error', errMsg);
                        }
                    };
                    xhr.onerror = function () {
                        sendBtn.disabled = false;
                        sendBtn.textContent = 'Send to PC';
                        progressTrack.classList.remove('show');
                        showAlert('error', 'Network error while uploading to PC.');
                    };
                    xhr.send(fd);
                });
            })();
            </script>
        </body>
        </html>
        """;
    }

    public static string RenderNotFoundPage(string message)
    {
        string safeMsg = WebUtility.HtmlEncode(message);
        return $$"""
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <title>LAN Vault Drop — Not Found</title>
            <style>{{SharedStyles}}</style>
        </head>
        <body>
            <div class="wrap">
                <div class="topbar">
                    <div class="brand">
                        <div class="brand-mark">LV</div>
                        <span>LAN Vault Drop</span>
                    </div>
                    <span class="pill danger">404</span>
                </div>
                <div class="card">
                    <h1>Drop Not Found</h1>
                    <p class="subtitle">{{safeMsg}}</p>
                </div>
            </div>
        </body>
        </html>
        """;
    }

    public static string FormatBytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB"];
        double value = bytes;
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return unit == 0
            ? string.Create(CultureInfo.InvariantCulture, $"{bytes} B")
            : string.Create(CultureInfo.InvariantCulture, $"{value:0.##} {units[unit]}");
    }
}
