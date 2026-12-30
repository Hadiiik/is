        /* ============================================================================
           CRYPTO ENGINE — مطابق حرفياً للسودوكود
           ============================================================================ */
        const Crypto = (function () {
            "use strict";

            // helpers
            function isUpper(c) { return c >= 'A' && c <= 'Z'; }
            function isLower(c) { return c >= 'a' && c <= 'z'; }
            function isLetter(c) { return isUpper(c) || isLower(c); }
            function mod26(x) { return ((x % 26) + 26) % 26; }
            function charToInt(c) { return c.charCodeAt(0) - 65; }
            function intToChar(v) { return String.fromCharCode(v + 65); }

            /* ---------- CAESAR ---------- */
            function CaesarEncrypt(text, key) {
                let result = "";
                for (const c of text) {
                    if (isLetter(c)) {
                        const offset = isUpper(c) ? 65 : 97;
                        const encrypted = String.fromCharCode(((c.charCodeAt(0) - offset + key) % 26 + 26) % 26 + offset);
                        result += encrypted;
                    } else {
                        result += c;
                    }
                }
                return result;
            }
            function CaesarDecrypt(text, key) {
                return CaesarEncrypt(text, 26 - (key % 26));
            }

            /* ---------- AFFINE ---------- */
            // ModInverse(a, m): brute 1..m-1, throws if none
            function ModInverse(a, m) {
                for (let x = 1; x <= m - 1; x++) {
                    if (((a * x) % m + m) % m === 1) return x;
                }
                throw new Error("No modular inverse!");
            }
            function AffineEncrypt(text, a, b) {
                let result = "";
                for (const c of text) {
                    if (isLetter(c)) {
                        const offset = isUpper(c) ? 65 : 97;
                        const p = c.charCodeAt(0) - offset;
                        const encrypted = ((a * p + b) % 26 + 26) % 26;
                        result += String.fromCharCode(encrypted + offset);
                    } else {
                        result += c;
                    }
                }
                return result;
            }
            function AffineDecrypt(text, a, b) {
                const a_inv = ModInverse(a, 26);
                let result = "";
                for (const c of text) {
                    if (isLetter(c)) {
                        const offset = isUpper(c) ? 65 : 97;
                        const cVal = c.charCodeAt(0) - offset;
                        const decrypted = ((a_inv * (cVal - b + 26)) % 26 + 26) % 26;
                        result += String.fromCharCode(decrypted + offset);
                    } else {
                        result += c;
                    }
                }
                return result;
            }

            /* ---------- VIGENERE ---------- */
            function VigenereEncrypt(text, key) {
                let result = "";
                let keyIndex = 0;
                const k = key.toUpperCase();
                for (const c of text) {
                    if (isLetter(c)) {
                        const offset = isUpper(c) ? 65 : 97;
                        const keyShift = k.charCodeAt(keyIndex % k.length) - 65;
                        const encrypted = String.fromCharCode(((c.charCodeAt(0) - offset + keyShift) % 26 + 26) % 26 + offset);
                        result += encrypted;
                        keyIndex++;
                    } else {
                        result += c;
                    }
                }
                return result;
            }
            function VigenereDecrypt(text, key) {
                let result = "";
                let keyIndex = 0;
                const k = key.toUpperCase();
                for (const c of text) {
                    if (isLetter(c)) {
                        const offset = isUpper(c) ? 65 : 97;
                        const keyShift = k.charCodeAt(keyIndex % k.length) - 65;
                        const decrypted = String.fromCharCode(((c.charCodeAt(0) - offset - keyShift + 26) % 26 + 26) % 26 + offset);
                        result += decrypted;
                        keyIndex++;
                    } else {
                        result += c;
                    }
                }
                return result;
            }

            /* ---------- HILL 2x2 ---------- */
            function MultiplyMatrixVector2(K, P) {
                const n = 2;
                const result = new Array(n);
                for (let i = 0; i < n; i++) {
                    let sum = 0;
                    for (let j = 0; j < n; j++) {
                        sum += K[i][j] * P[j];
                    }
                    result[i] = ((sum % 26) + 26) % 26;
                }
                return result;
            }
            function Determinant2x2(K) {
                return ((K[0][0] * K[1][1] - K[0][1] * K[1][0]) % 26 + 26) % 26;
            }
            // ModInverse(a) → -1 if none
            function ModInverse26(a) {
                a = ((a % 26) + 26) % 26;
                for (let x = 1; x <= 25; x++) {
                    if (((a * x) % 26 + 26) % 26 === 1) return x;
                }
                return -1;
            }
            function InverseMatrix2x2(K) {
                const det = Determinant2x2(K);
                const detInv = ModInverse26(det);
                if (detInv === -1) throw new Error("No inverse mod 26");
                const a = K[0][0], b = K[0][1], c = K[1][0], d = K[1][1];
                const adj = [[d, -b], [-c, a]];
                const Kinv = [[0, 0], [0, 0]];
                for (let i = 0; i < 2; i++) {
                    for (let j = 0; j < 2; j++) {
                        let v = (adj[i][j] * detInv) % 26;
                        if (v < 0) v += 26;
                        Kinv[i][j] = v;
                    }
                }
                return Kinv;
            }
            function HillEncrypt(plaintext, K) {
                plaintext = plaintext.toUpperCase().replace(/ /g, "");
                if (plaintext.length % 2 !== 0) plaintext += "X";
                let result = "";
                for (let i = 0; i < plaintext.length; i += 2) {
                    const P = [charToInt(plaintext[i]), charToInt(plaintext[i + 1])];
                    const C = MultiplyMatrixVector2(K, P);
                    result += intToChar(C[0]) + intToChar(C[1]);
                }
                return result;
            }
            function HillDecrypt(ciphertext, K) {
                const Kinv = InverseMatrix2x2(K);
                let result = "";
                for (let i = 0; i < ciphertext.length; i += 2) {
                    const C = [charToInt(ciphertext[i]), charToInt(ciphertext[i + 1])];
                    const P = MultiplyMatrixVector2(Kinv, C);
                    result += intToChar(P[0]) + intToChar(P[1]);
                }
                return result;
            }

            /* ---------- HILL 3x3 + B ---------- */
            function GKR(row, col, k) {
                if (row === 3) return;
                k[row][col] = Math.floor(Math.random() * 26);
                if (col < 2) GKR(row, col + 1, k);
                else GKR(row + 1, 0, k);
            }
            function GBR(index, B) {
                if (index === 3) return;
                B[index] = Math.floor(Math.random() * 26);
                GBR(index + 1, B);
            }
            function TextToVector(s) {
                const v = [0, 0, 0];
                for (let i = 0; i < 3; i++) v[i] = s.charCodeAt(i) - 65;
                return v;
            }
            function VectorToText(v) {
                let out = "";
                for (let i = 0; i < 3; i++) out += String.fromCharCode(v[i] + 65);
                return out;
            }
            function MultiplyMatrixVector3(M, vec) {
                const result = [0, 0, 0];
                for (let i = 0; i < 3; i++) {
                    let s = 0;
                    for (let j = 0; j < 3; j++) s += M[i][j] * vec[j];
                    result[i] = ((s % 26) + 26) % 26;
                }
                return result;
            }
            function GetMinor(M, n, rowToRemove, colToRemove) {
                const minor = [];
                for (let i = 0; i < n; i++) {
                    if (i === rowToRemove) continue;
                    const row = [];
                    for (let j = 0; j < n; j++) {
                        if (j === colToRemove) continue;
                        row.push(M[i][j]);
                    }
                    minor.push(row);
                }
                return minor;
            }
            function Determinant(M, n) {
                if (n === 1) return M[0][0];
                if (n === 2) return ((M[0][0] * M[1][1] - M[0][1] * M[1][0]) % 26 + 26) % 26;
                let det = 0;
                let sign = 1;
                for (let col = 0; col < n; col++) {
                    const minor = GetMinor(M, n, 0, col);
                    det = det + sign * M[0][col] * Determinant(minor, n - 1);
                    sign = -sign;
                }
                det = det % 26;
                if (det < 0) det += 26;
                return det;
            }
            function CofactorRecursive(M, n) {
                const C = [];
                for (let i = 0; i < n; i++) {
                    C.push(new Array(n).fill(0));
                }
                for (let i = 0; i < n; i++) {
                    for (let j = 0; j < n; j++) {
                        const minor = GetMinor(M, n, i, j);
                        const sign = ((i + j) % 2 === 0) ? 1 : -1;
                        let co = sign * Determinant(minor, n - 1);
                        co = ((co % 26) + 26) % 26;
                        C[i][j] = co;
                    }
                }
                return C;
            }
            function AdjointRecursive(C, n) {
                const adj = [];
                for (let i = 0; i < n; i++) adj.push(new Array(n).fill(0));
                for (let i = 0; i < n; i++) {
                    for (let j = 0; j < n; j++) {
                        adj[j][i] = C[i][j];
                    }
                }
                return adj;
            }
            function InverseMatrixRecursive(M, n) {
                const det = Determinant(M, n);
                const invDet = ModInverse26(det);
                if (invDet === -1) throw new Error("Matrix not invertible under mod 26.");
                const C = CofactorRecursive(M, n);
                const adj = AdjointRecursive(C, n);
                const inv = [];
                for (let i = 0; i < n; i++) inv.push(new Array(n).fill(0));
                for (let i = 0; i < n; i++) {
                    for (let j = 0; j < n; j++) {
                        let v = (adj[i][j] * invDet) % 26;
                        if (v < 0) v += 26;
                        inv[i][j] = v;
                    }
                }
                return inv;
            }
            function EncryptVector(P, K, B) {
                const C = MultiplyMatrixVector3(K, P);
                for (let i = 0; i < 3; i++) C[i] = ((C[i] + B[i]) % 26 + 26) % 26;
                return C;
            }
            function DecryptVector(C, K, B) {
                const temp = [0, 0, 0];
                for (let i = 0; i < 3; i++) {
                    temp[i] = ((C[i] - B[i]) % 26 + 26) % 26;
                }
                const Kinv = InverseMatrixRecursive(K, 3);
                return MultiplyMatrixVector3(Kinv, temp);
            }

            return {
                isLetter, isUpper, isLower, mod26, charToInt, intToChar,
                CaesarEncrypt, CaesarDecrypt,
                ModInverse, AffineEncrypt, AffineDecrypt,
                VigenereEncrypt, VigenereDecrypt,
                MultiplyMatrixVector2, Determinant2x2, ModInverse26, InverseMatrix2x2,
                HillEncrypt, HillDecrypt,
                GKR, GBR, TextToVector, VectorToText, MultiplyMatrixVector3,
                GetMinor, Determinant, CofactorRecursive, AdjointRecursive,
                InverseMatrixRecursive, EncryptVector, DecryptVector
            };
        })();

        /* ============================================================================
           UI HELPERS
           ============================================================================ */
        const UI = (function () {
            "use strict";
            const toastsEl = document.getElementById('toasts');
            const tipEl = document.getElementById('tip');

            function toast(msg, type) {
                const el = document.createElement('div');
                el.className = 'toast ' + (type === 'err' ? 'err' : type === 'ok' ? 'ok' : '');
                el.innerHTML = '<span class="ico">' + (type === 'err' ? '⚠' : type === 'ok' ? '✓' : 'ℹ') + '</span><span>' + msg + '</span>';
                toastsEl.appendChild(el);
                setTimeout(() => {
                    el.classList.add('out');
                    setTimeout(() => el.remove(), 350);
                }, 3200);
            }
            function showTip(x, y, text) {
                tipEl.textContent = text;
                tipEl.style.left = x + 'px';
                tipEl.style.top = y + 'px';
                tipEl.classList.add('show');
            }
            function hideTip() { tipEl.classList.remove('show'); }

            function debounce(fn, ms) {
                let t;
                return function (...args) {
                    clearTimeout(t);
                    t = setTimeout(() => fn.apply(this, args), ms);
                };
            }
            function escapeHTML(s) {
                return String(s).replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
            }
            function renderResult(el, text, cls, stagger) {
                el.innerHTML = '';
                const chars = [...text];
                chars.forEach((ch, i) => {
                    const span = document.createElement('span');
                    span.className = 'ch ' + (cls || '');
                    span.textContent = ch;
                    span.style.animationDelay = (stagger ? i * 18 : 0) + 'ms';
                    el.appendChild(span);
                });
            }
            function animateNumber(el, from, to, dur, fmt) {
                const start = performance.now();
                function step(t) {
                    const p = Math.min(1, (t - start) / (dur || 600));
                    const eased = 1 - Math.pow(1 - p, 3);
                    const val = from + (to - from) * eased;
                    el.textContent = fmt ? fmt(val) : Math.round(val).toLocaleString('en-US');
                    if (p < 1) requestAnimationFrame(step);
                }
                requestAnimationFrame(step);
            }
            return { toast, showTip, hideTip, debounce, escapeHTML, renderResult, animateNumber };
        })();

        /* ============================================================================
           APP STATE & ROUTER
           ============================================================================ */
        const App = {
            state: {
                view: 'caesar',
                caesar: { plain: 'HELLO WORLD', key: 3 },
                affine: { plain: 'HELLO WORLD', a: 5, b: 8 },
                vigenere: { plain: 'HELLO WORLD', key: 'KEY' },
                hill2: { plain: 'HELP', K: [[3, 3], [2, 5]] },
                hill3: { plain: 'HELLO WORLD', K: [[6, 24, 1], [13, 16, 10], [20, 17, 15]], B: [0, 0, 0] }
            },
            render: function () {
                if (this.state.view === 'caesar') renderCaesar();
                if (this.state.view === 'affine') renderAffine();
                if (this.state.view === 'vigenere') renderVigenere();
                if (this.state.view === 'hill2') renderHill2();
                if (this.state.view === 'hill3') renderHill3();
            }
        };

        /* ============================================================================
           VIEW SWITCHING
           ============================================================================ */
        document.querySelectorAll('.nav-item').forEach(item => {
            item.addEventListener('click', () => {
                const view = item.dataset.view;
                document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
                item.classList.add('active');
                document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
                document.getElementById('view-' + view).classList.add('active');
                App.state.view = view;
                if (view === 'compare') renderCompare();
                if (view === 'caesar') renderCaesar();
                if (view === 'affine') renderAffine();
                if (view === 'vigenere') renderVigenere();
                if (view === 'hill2') renderHill2();
                if (view === 'hill3') renderHill3();
            });
        });

        // inner tabs
        document.querySelectorAll('.view').forEach(view => {
            view.querySelectorAll('.tab').forEach(tab => {
                tab.addEventListener('click', () => {
                    view.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
                    tab.classList.add('active');
                    view.querySelectorAll('.tab-content').forEach(tc => tc.classList.add('hidden'));
                    const tc = view.querySelector('.tab-content[data-tab="' + tab.dataset.tab + '"]');
                    if (tc) tc.classList.remove('hidden');
                });
            });
        });

        // explainer toggles
        document.querySelectorAll('.why-toggle').forEach(t => {
            t.addEventListener('click', () => {
                const exp = t.closest('.explainer');
                exp.classList.toggle('open');
            });
        });

        // panel cursor glow
        document.addEventListener('mousemove', e => {
            document.querySelectorAll('.panel').forEach(p => {
                const r = p.getBoundingClientRect();
                if (e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom) {
                    p.style.setProperty('--mx', ((e.clientX - r.left) / r.width * 100) + '%');
                    p.style.setProperty('--my', ((e.clientY - r.top) / r.height * 100) + '%');
                }
            });
        });

        /* ============================================================================
           CAESAR VIEW
           ============================================================================ */
        function renderCaesar() {
            const st = App.state.caesar;
            const out = Crypto.CaesarEncrypt(st.plain, st.key);
            const back = Crypto.CaesarDecrypt(out, st.key);
            UI.renderResult(document.getElementById('caesar-out'), out, 'cipher', true);
            UI.renderResult(document.getElementById('caesar-back'), back, 'plain', true);
            document.getElementById('caesar-key-val').textContent = st.key;
            document.getElementById('caesar-out-meta').textContent = 'key=' + st.key;
            document.getElementById('caesar-key').value = st.key;
            renderCaesarRing();
            renderCaesarStrip();
            renderCaesarFreq(out);
        }

        // Caesar ring (SVG, draggable)
        let caesarRingAngle = 0;
        function renderCaesarRing() {
            const wrap = document.getElementById('caesar-ring-wrap');
            const size = 320, cx = size / 2, cy = size / 2, r = 120;
            const key = App.state.caesar.key;
            wrap.innerHTML = '';
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%');
            svg.setAttribute('height', '320');
            // outer ring
            const ring = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
            ring.setAttribute('cx', cx); ring.setAttribute('cy', cy); ring.setAttribute('r', r);
            ring.setAttribute('fill', 'none'); ring.setAttribute('stroke', 'rgba(120,160,220,.25)');
            ring.setAttribute('stroke-width', '2');
            svg.appendChild(ring);
            // 26 letters
            const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
            g.setAttribute('id', 'caesar-ring-g');
            for (let i = 0; i < 26; i++) {
                const ang = (i / 26) * Math.PI * 2 - Math.PI / 2;
                const x = cx + Math.cos(ang) * r;
                const y = cy + Math.sin(ang) * r;
                const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                t.setAttribute('x', x); t.setAttribute('y', y);
                t.setAttribute('text-anchor', 'middle');
                t.setAttribute('dominant-baseline', 'middle');
                t.setAttribute('font-size', '11');
                t.setAttribute('fill', i === key ? '#ffcf5c' : '#93a4c4');
                t.setAttribute('font-weight', i === key ? '700' : '400');
                t.textContent = String.fromCharCode(65 + i);
                g.appendChild(t);
            }
            svg.appendChild(g);
            // inner marker (gold) at key
            const marker = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
            const mAng = (key / 26) * Math.PI * 2 - Math.PI / 2;
            marker.setAttribute('cx', cx + Math.cos(mAng) * (r - 28));
            marker.setAttribute('cy', cy + Math.sin(mAng) * (r - 28));
            marker.setAttribute('r', '9');
            marker.setAttribute('fill', '#ffcf5c');
            marker.setAttribute('filter', 'drop-shadow(0 0 8px rgba(255,207,92,.7))');
            svg.appendChild(marker);
            // center text
            const ct = document.createElementNS('http://www.w3.org/2000/svg', 'text');
            ct.setAttribute('x', cx); ct.setAttribute('y', cy);
            ct.setAttribute('text-anchor', 'middle'); ct.setAttribute('dominant-baseline', 'middle');
            ct.setAttribute('font-size', '36'); ct.setAttribute('fill', '#ffcf5c'); ct.setAttribute('font-weight', '700');
            ct.textContent = key;
            svg.appendChild(ct);
            wrap.appendChild(svg);

            // drag
            let dragging = false, lastAngle = 0;
            svg.style.cursor = 'grab';
            svg.addEventListener('pointerdown', e => {
                dragging = true; svg.style.cursor = 'grabbing';
                const rect = svg.getBoundingClientRect();
                lastAngle = Math.atan2(e.clientY - rect.top - cy, e.clientX - rect.left - cx);
                svg.setPointerCapture(e.pointerId);
            });
            svg.addEventListener('pointermove', e => {
                if (!dragging) return;
                const rect = svg.getBoundingClientRect();
                const ang = Math.atan2(e.clientY - rect.top - cy, e.clientX - rect.left - cx);
                let diff = ang - lastAngle;
                if (diff > Math.PI) diff -= Math.PI * 2;
                if (diff < -Math.PI) diff += Math.PI * 2;
                caesarRingAngle += diff;
                lastAngle = ang;
                const step = Math.round(caesarRingAngle / (Math.PI * 2 / 26));
                const newKey = ((step % 26) + 26) % 26;
                if (newKey !== App.state.caesar.key) {
                    App.state.caesar.key = newKey;
                    const deb = UI.debounce(() => {
                        renderCaesar();
                    }, 40);
                    deb();
                }
            });
            svg.addEventListener('pointerup', () => { dragging = false; svg.style.cursor = 'grab'; });
        }

        function renderCaesarStrip() {
            const strip = document.getElementById('caesar-strip');
            strip.innerHTML = '';
            const plain = App.state.caesar.plain;
            for (let k = 0; k < 26; k++) {
                const cell = document.createElement('span');
                cell.className = 'ch';
                cell.style.cursor = 'pointer';
                cell.style.color = k === App.state.caesar.key ? '#ffcf5c' : '#93a4c4';
                cell.style.fontWeight = k === App.state.caesar.key ? '700' : '400';
                cell.title = 'key=' + k;
                cell.textContent = String.fromCharCode(65 + k);
                cell.addEventListener('click', () => {
                    App.state.caesar.key = k;
                    renderCaesar();
                });
                strip.appendChild(cell);
            }
        }

        function renderCaesarFreq(text) {
            const wrap = document.getElementById('caesar-freq');
            wrap.innerHTML = '';
            const freq = new Array(26).fill(0);
            for (const c of text.toUpperCase()) {
                if (Crypto.isLetter(c)) freq[c.charCodeAt(0) - 65]++;
            }
            const max = Math.max(1, ...freq);
            const w = 600, h = 200, pad = 20;
            const bw = (w - pad * 2) / 26;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
            svg.setAttribute('width', '100%');
            for (let i = 0; i < 26; i++) {
                const bh = (freq[i] / max) * (h - pad * 2 - 20);
                const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
                rect.setAttribute('x', pad + i * bw + 2);
                rect.setAttribute('y', h - pad - bh);
                rect.setAttribute('width', bw - 4);
                rect.setAttribute('height', bh);
                rect.setAttribute('rx', 3);
                rect.setAttribute('fill', 'url(#freqGrad)');
                rect.style.animation = `bruteIn .4s ${i * 12}ms both`;
                svg.appendChild(rect);
                const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                t.setAttribute('x', pad + i * bw + bw / 2);
                t.setAttribute('y', h - 4);
                t.setAttribute('text-anchor', 'middle');
                t.setAttribute('font-size', '8');
                t.setAttribute('fill', '#93a4c4');
                t.textContent = String.fromCharCode(65 + i);
                svg.appendChild(t);
            }
            const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs');
            defs.innerHTML = '<linearGradient id="freqGrad" x1="0" y1="1" x2="0" y2="0"><stop offset="0%" stop-color="#19b8d8"/><stop offset="100%" stop-color="#b07cff"/></linearGradient>';
            svg.insertBefore(defs, svg.firstChild);
            wrap.appendChild(svg);
        }

        // Caesar inputs
        document.getElementById('caesar-plain').addEventListener('input', UI.debounce(e => {
            App.state.caesar.plain = e.target.value;
            renderCaesar();
        }, 80));
        document.getElementById('caesar-key').addEventListener('input', UI.debounce(e => {
            App.state.caesar.key = parseInt(e.target.value);
            renderCaesar();
        }, 40));
        document.getElementById('caesar-enc').addEventListener('click', () => {
            App.state.caesar.plain = document.getElementById('caesar-plain').value;
            renderCaesar();
            UI.toast('تم التشفير بمفتاح ' + App.state.caesar.key, 'ok');
        });
        document.getElementById('caesar-dec').addEventListener('click', () => {
            const out = Crypto.CaesarEncrypt(App.state.caesar.plain, App.state.caesar.key);
            App.state.caesar.plain = Crypto.CaesarDecrypt(out, App.state.caesar.key);
            document.getElementById('caesar-plain').value = App.state.caesar.plain;
            renderCaesar();
            UI.toast('تم فك التشفير', 'ok');
        });
        document.getElementById('caesar-example').addEventListener('click', () => {
            App.state.caesar.plain = 'HELLO';
            App.state.caesar.key = 3;
            document.getElementById('caesar-plain').value = 'HELLO';
            document.getElementById('caesar-key').value = 3;
            renderCaesar();
            UI.toast('HELLO → KHOOR', 'ok');
        });

        // Caesar brute force
        document.getElementById('caesar-brute').addEventListener('click', () => {
            const wall = document.getElementById('caesar-brute-wall');
            wall.innerHTML = '';
            const plain = App.state.caesar.plain;
            let i = 0;
            const timer = setInterval(() => {
                if (i >= 26) {
                    clearInterval(timer);
                    return;
                }
                const cell = document.createElement('div');
                cell.className = 'brute-cell' + (i === App.state.caesar.key ? ' hit' : '');
                const txt = Crypto.CaesarEncrypt(plain, i);
                cell.innerHTML = '<b>' + i + '</b><span>' + UI.escapeHTML(txt.slice(0, 12)) + '</span>';
                wall.appendChild(cell);
                if (i === App.state.caesar.key) {
                    cell.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
                }
                i++;
            }, 45);
        });
        document.getElementById('caesar-brute-clear').addEventListener('click', () => {
            document.getElementById('caesar-brute-wall').innerHTML = '';
        });

        /* ============================================================================
           AFFINE VIEW
           ============================================================================ */
        function renderAffine() {
            const st = App.state.affine;
            let out, back, invText;
            try {
                out = Crypto.AffineEncrypt(st.plain, st.a, st.b);
                back = Crypto.AffineDecrypt(out, st.a, st.b);
                const inv = Crypto.ModInverse(st.a, 26);
                invText = 'a⁻¹=' + inv;
                document.getElementById('affine-inv-badge').textContent = invText;
                document.getElementById('affine-inv-badge').className = 'badge gold';
            } catch (e) {
                out = '';
                back = '';
                document.getElementById('affine-inv-badge').textContent = 'لا يوجد معكوس';
                document.getElementById('affine-inv-badge').className = 'badge red';
            }
            UI.renderResult(document.getElementById('affine-out'), out, 'cipher', true);
            UI.renderResult(document.getElementById('affine-back'), back, 'plain', true);
            document.getElementById('affine-a-val').textContent = st.a;
            document.getElementById('affine-b-val').textContent = st.b;
            document.getElementById('affine-a').value = st.a;
            document.getElementById('affine-b').value = st.b;
            renderAffineGrid();
            renderAffineChord();
            renderAffineHeat();
        }

        function renderAffineGrid() {
            const wrap = document.getElementById('affine-grid-wrap');
            wrap.innerHTML = '';
            const size = 340, cell = size / 26;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%');
            svg.setAttribute('height', '340');
            const validA = new Set();
            for (let a = 1; a < 26; a++) {
                if (Crypto.ModInverse26(a) !== -1) validA.add(a);
            }
            for (let a = 1; a < 26; a++) {
                for (let b = 0; b < 26; b++) {
                    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
                    rect.setAttribute('x', (a - 1) * cell);
                    rect.setAttribute('y', b * cell);
                    rect.setAttribute('width', cell - 1);
                    rect.setAttribute('height', cell - 1);
                    rect.setAttribute('rx', 2);
                    const isValid = validA.has(a);
                    const isSel = (a === App.state.affine.a && b === App.state.affine.b);
                    rect.setAttribute('fill', isSel ? '#ffcf5c' : isValid ? 'rgba(62,230,255,.28)' : 'rgba(255,92,122,.10)');
                    rect.setAttribute('stroke', isSel ? '#ffcf5c' : 'none');
                    rect.style.cursor = isValid ? 'pointer' : 'default';
                    rect.style.animation = `bruteIn .3s ${(a * 26 + b) * 0.3}ms both`;
                    if (isValid) {
                        rect.addEventListener('click', () => {
                            App.state.affine.a = a;
                            App.state.affine.b = b;
                            renderAffine();
                        });
                        rect.addEventListener('mouseenter', e => UI.showTip(e.clientX, e.clientY, `a=${a}, b=${b}`));
                        rect.addEventListener('mouseleave', UI.hideTip);
                    }
                    svg.appendChild(rect);
                }
            }
            wrap.appendChild(svg);
        }

        function renderAffineChord() {
            const wrap = document.getElementById('affine-chord-wrap');
            wrap.innerHTML = '';
            const size = 340, cx = size / 2, cy = size / 2, r = 130;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%');
            svg.setAttribute('height', '340');
            const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
            circle.setAttribute('cx', cx); circle.setAttribute('cy', cy); circle.setAttribute('r', r);
            circle.setAttribute('fill', 'none'); circle.setAttribute('stroke', 'rgba(120,160,220,.25)');
            svg.appendChild(circle);
            const { a, b } = App.state.affine;
            let valid = true;
            try { Crypto.ModInverse(a, 26); } catch (e) { valid = false; }
            if (valid) {
                for (let p = 0; p < 26; p++) {
                    const c = ((a * p + b) % 26 + 26) % 26;
                    const a1 = (p / 26) * Math.PI * 2 - Math.PI / 2;
                    const a2 = (c / 26) * Math.PI * 2 - Math.PI / 2;
                    const x1 = cx + Math.cos(a1) * r, y1 = cy + Math.sin(a1) * r;
                    const x2 = cx + Math.cos(a2) * r, y2 = cy + Math.sin(a2) * r;
                    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
                    line.setAttribute('x1', x1); line.setAttribute('y1', y1);
                    line.setAttribute('x2', x2); line.setAttribute('y2', y2);
                    line.setAttribute('stroke', 'rgba(176,124,255,.22)');
                    line.setAttribute('stroke-width', '1');
                    line.style.strokeDasharray = '200';
                    line.style.strokeDashoffset = '200';
                    line.style.animation = `drawLine .6s ${p * 20}ms forwards`;
                    svg.appendChild(line);
                }
            }
            for (let i = 0; i < 26; i++) {
                const ang = (i / 26) * Math.PI * 2 - Math.PI / 2;
                const x = cx + Math.cos(ang) * r, y = cy + Math.sin(ang) * r;
                const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
                dot.setAttribute('cx', x); dot.setAttribute('cy', y); dot.setAttribute('r', '4');
                dot.setAttribute('fill', '#3ee6ff');
                svg.appendChild(dot);
                const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                t.setAttribute('x', x); t.setAttribute('y', y);
                t.setAttribute('text-anchor', 'middle'); t.setAttribute('dominant-baseline', 'middle');
                t.setAttribute('font-size', '9'); t.setAttribute('fill', '#e8eefb');
                t.textContent = String.fromCharCode(65 + i);
                svg.appendChild(t);
            }
            const style = document.createElementNS('http://www.w3.org/2000/svg', 'style');
            style.textContent = '@keyframes drawLine{to{stroke-dashoffset:0}}';
            svg.appendChild(style);
            wrap.appendChild(svg);
        }

        function renderAffineHeat() {
            const wrap = document.getElementById('affine-heat');
            wrap.innerHTML = '';
            const first = App.state.affine.plain.replace(/[^A-Za-z]/g, '')[0] || 'A';
            const p = first.toUpperCase().charCodeAt(0) - 65;
            const validA = new Set();
            for (let a = 1; a < 26; a++) if (Crypto.ModInverse26(a) !== -1) validA.add(a);
            const size = 340, cell = size / 26;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '340');
            for (let a = 1; a < 26; a++) {
                for (let b = 0; b < 26; b++) {
                    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
                    rect.setAttribute('x', (a - 1) * cell);
                    rect.setAttribute('y', b * cell);
                    rect.setAttribute('width', cell - 1);
                    rect.setAttribute('height', cell - 1);
                    rect.setAttribute('rx', 2);
                    if (validA.has(a)) {
                        const c = ((a * p + b) % 26 + 26) % 26;
                        const hue = 190 + (c / 26) * 100;
                        rect.setAttribute('fill', `hsla(${hue},70%,55%,.55)`);
                    } else {
                        rect.setAttribute('fill', 'rgba(255,92,122,.08)');
                    }
                    rect.addEventListener('mouseenter', e => UI.showTip(e.clientX, e.clientY, `a=${a} b=${b}`));
                    rect.addEventListener('mouseleave', UI.hideTip);
                    svg.appendChild(rect);
                }
            }
            wrap.appendChild(svg);
        }

        // affine inputs
        document.getElementById('affine-plain').addEventListener('input', UI.debounce(e => {
            App.state.affine.plain = e.target.value;
            renderAffine();
        }, 80));
        document.getElementById('affine-a').addEventListener('input', UI.debounce(e => {
            App.state.affine.a = parseInt(e.target.value);
            renderAffine();
        }, 40));
        document.getElementById('affine-b').addEventListener('input', UI.debounce(e => {
            App.state.affine.b = parseInt(e.target.value);
            renderAffine();
        }, 40));
        document.getElementById('affine-enc').addEventListener('click', () => {
            try {
                const out = Crypto.AffineEncrypt(App.state.affine.plain, App.state.affine.a, App.state.affine.b);
                renderAffine();
                UI.toast('تم التشفير', 'ok');
            } catch (e) { UI.toast('خطأ: ' + e.message, 'err'); }
        });
        document.getElementById('affine-dec').addEventListener('click', () => {
            try {
                const out = Crypto.AffineEncrypt(App.state.affine.plain, App.state.affine.a, App.state.affine.b);
                App.state.affine.plain = Crypto.AffineDecrypt(out, App.state.affine.a, App.state.affine.b);
                document.getElementById('affine-plain').value = App.state.affine.plain;
                renderAffine();
                UI.toast('تم فك التشفير', 'ok');
            } catch (e) { UI.toast('خطأ: ' + e.message, 'err'); }
        });
        document.getElementById('affine-bad').addEventListener('click', () => {
            App.state.affine.a = 2;
            document.getElementById('affine-a').value = 2;
            renderAffine();
            const panel = document.getElementById('affine-out').closest('.panel');
            panel.classList.remove('shake'); void panel.offsetWidth; panel.classList.add('shake');
            UI.toast('a=2 غير قابل للعكس لأن gcd(2,26)=2', 'err');
        });
        document.getElementById('affine-example').addEventListener('click', () => {
            App.state.affine.plain = 'HELLO';
            App.state.affine.a = 5;
            App.state.affine.b = 8;
            document.getElementById('affine-plain').value = 'HELLO';
            document.getElementById('affine-a').value = 5;
            document.getElementById('affine-b').value = 8;
            renderAffine();
            UI.toast('HELLO → RCLLA', 'ok');
        });

        // affine brute
        document.getElementById('affine-brute').addEventListener('click', () => {
            const wall = document.getElementById('affine-brute-wall');
            wall.innerHTML = '';
            const plain = App.state.affine.plain;
            const validA = [];
            for (let a = 1; a < 26; a++) if (Crypto.ModInverse26(a) !== -1) validA.push(a);
            let idx = 0;
            const total = validA.length * 26;
            const timer = setInterval(() => {
                if (idx >= total) { clearInterval(timer); return; }
                const a = validA[Math.floor(idx / 26)];
                const b = idx % 26;
                const cell = document.createElement('div');
                cell.className = 'brute-cell' + (a === App.state.affine.a && b === App.state.affine.b ? ' hit' : '');
                let txt = '';
                try { txt = Crypto.AffineEncrypt(plain, a, b).slice(0, 10); } catch (e) { txt = '—'; }
                cell.innerHTML = '<b>' + a + ',' + b + '</b><span>' + UI.escapeHTML(txt) + '</span>';
                wall.appendChild(cell);
                idx++;
            }, 8);
        });
        document.getElementById('affine-brute-clear').addEventListener('click', () => {
            document.getElementById('affine-brute-wall').innerHTML = '';
        });

        /* ============================================================================
           VIGENERE VIEW
           ============================================================================ */
        function renderVigenere() {
            const st = App.state.vigenere;
            const key = st.key.toUpperCase() || 'A';
            const out = Crypto.VigenereEncrypt(st.plain, key);
            const back = Crypto.VigenereDecrypt(out, key);
            UI.renderResult(document.getElementById('vig-out'), out, 'cipher', true);
            UI.renderResult(document.getElementById('vig-back'), back, 'plain', true);
            // key ribbon
            const ribbon = document.getElementById('vig-key-ribbon');
            ribbon.innerHTML = '';
            let ki = 0;
            for (const c of st.plain) {
                const span = document.createElement('span');
                span.className = 'ch';
                if (Crypto.isLetter(c)) {
                    span.textContent = key[ki % key.length];
                    span.style.color = '#ffcf5c';
                    ki++;
                } else {
                    span.textContent = '·';
                    span.style.color = '#5b6a86';
                }
                ribbon.appendChild(span);
            }
            renderVigTabula();
            renderVigCube();
            renderVigHeat();
        }

        function renderVigTabula() {
            const wrap = document.getElementById('vig-tabula');
            wrap.innerHTML = '';
            const size = 400, cell = size / 26;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '400');
            const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
            for (let i = 0; i < 26; i++) {
                for (let j = 0; j < 26; j++) {
                    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
                    rect.setAttribute('x', j * cell);
                    rect.setAttribute('y', i * cell);
                    rect.setAttribute('width', cell - 0.5);
                    rect.setAttribute('height', cell - 0.5);
                    rect.setAttribute('fill', 'rgba(120,160,220,.06)');
                    svg.appendChild(rect);
                }
            }
            // path for first few chars
            const st = App.state.vigenere;
            const key = st.key.toUpperCase() || 'A';
            let ki = 0;
            const pts = [];
            for (const c of st.plain) {
                if (!Crypto.isLetter(c)) continue;
                const row = key.charCodeAt(ki % key.length) - 65;
                const col = c.toUpperCase().charCodeAt(0) - 65;
                const x = col * cell + cell / 2;
                const y = row * cell + cell / 2;
                pts.push({ x, y });
                ki++;
                if (pts.length >= 12) break;
            }
            if (pts.length > 1) {
                const path = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
                path.setAttribute('points', pts.map(p => p.x + ',' + p.y).join(' '));
                path.setAttribute('fill', 'none');
                path.setAttribute('stroke', '#3ee6ff');
                path.setAttribute('stroke-width', '2');
                path.setAttribute('stroke-linejoin', 'round');
                path.setAttribute('filter', 'drop-shadow(0 0 6px rgba(62,230,255,.8))');
                const len = path.getTotalLength ? 400 : 400;
                path.style.strokeDasharray = '500';
                path.style.strokeDashoffset = '500';
                path.style.animation = 'drawVig 1.2s var(--ease) forwards';
                svg.appendChild(path);
            }
            pts.forEach(p => {
                const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
                dot.setAttribute('cx', p.x); dot.setAttribute('cy', p.y);
                dot.setAttribute('r', '3');
                dot.setAttribute('fill', '#b07cff');
                dot.setAttribute('filter', 'drop-shadow(0 0 5px rgba(176,124,255,.9))');
                svg.appendChild(dot);
            });
            const style = document.createElementNS('http://www.w3.org/2000/svg', 'style');
            style.textContent = '@keyframes drawVig{to{stroke-dashoffset:0}}';
            svg.appendChild(style);
            wrap.appendChild(svg);
        }

        function renderVigCube() {
            const wrap = document.getElementById('vig-cube');
            wrap.innerHTML = '';
            const size = 340;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '340');
            const cx = size / 2, cy = size / 2, s = 90;
            // simple isometric cube
            const A = { x: cx, y: cy - s };
            const B = { x: cx + s, y: cy - s / 2 };
            const C = { x: cx + s, y: cy + s / 2 };
            const D = { x: cx, y: cy + s };
            const E = { x: cx - s, y: cy + s / 2 };
            const F = { x: cx - s, y: cy - s / 2 };
            const edges = [[A, B], [B, C], [C, D], [D, E], [E, F], [F, A], [A, D], [B, E], [C, F]];
            edges.forEach(([p1, p2]) => {
                const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
                line.setAttribute('x1', p1.x); line.setAttribute('y1', p1.y);
                line.setAttribute('x2', p2.x); line.setAttribute('y2', p2.y);
                line.setAttribute('stroke', 'rgba(62,230,255,.4)');
                line.setAttribute('stroke-width', '1.5');
                svg.appendChild(line);
            });
            // point from key
            const key = App.state.vigenere.key.toUpperCase() || 'AAA';
            const kx = ((key.charCodeAt(0) - 65) / 25) * 2 - 1;
            const ky = ((key.charCodeAt(1 % key.length) - 65) / 25) * 2 - 1;
            const kz = ((key.charCodeAt(2 % key.length) - 65) / 25) * 2 - 1;
            const px = cx + kx * s * 0.7;
            const py = cy - ky * s * 0.7 + kz * s * 0.3;
            const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
            dot.setAttribute('cx', px); dot.setAttribute('cy', py); dot.setAttribute('r', '7');
            dot.setAttribute('fill', '#ffcf5c');
            dot.setAttribute('filter', 'drop-shadow(0 0 8px rgba(255,207,92,.9))');
            svg.appendChild(dot);
            const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
            t.setAttribute('x', px); t.setAttribute('y', py - 12);
            t.setAttribute('text-anchor', 'middle'); t.setAttribute('font-size', '11');
            t.setAttribute('fill', '#ffcf5c');
            t.textContent = key.slice(0, 3);
            svg.appendChild(t);
            wrap.appendChild(svg);
        }

        function renderVigHeat() {
            const wrap = document.getElementById('vig-heat');
            wrap.innerHTML = '';
            const first = App.state.vigenere.plain.replace(/[^A-Za-z]/g, '')[0] || 'A';
            const p = first.toUpperCase().charCodeAt(0) - 65;
            const size = 300;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '300');
            const cell = size / 26;
            for (let k = 0; k < 26; k++) {
                const c = (p + k) % 26;
                const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
                rect.setAttribute('x', k * cell); rect.setAttribute('y', 0);
                rect.setAttribute('width', cell - 1); rect.setAttribute('height', size);
                const hue = 190 + (c / 26) * 100;
                rect.setAttribute('fill', `hsla(${hue},70%,55%,.45)`);
                svg.appendChild(rect);
                const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                t.setAttribute('x', k * cell + cell / 2); t.setAttribute('y', size - 6);
                t.setAttribute('text-anchor', 'middle'); t.setAttribute('font-size', '7');
                t.setAttribute('fill', '#93a4c4');
                t.textContent = String.fromCharCode(65 + k);
                svg.appendChild(t);
            }
            wrap.appendChild(svg);
        }

        // vigenere inputs
        document.getElementById('vig-plain').addEventListener('input', UI.debounce(e => {
            App.state.vigenere.plain = e.target.value;
            renderVigenere();
        }, 80));
        document.getElementById('vig-key').addEventListener('input', UI.debounce(e => {
            App.state.vigenere.key = e.target.value || 'A';
            renderVigenere();
        }, 80));
        document.getElementById('vig-enc').addEventListener('click', () => {
            App.state.vigenere.plain = document.getElementById('vig-plain').value;
            App.state.vigenere.key = document.getElementById('vig-key').value || 'A';
            renderVigenere();
            UI.toast('تم التشفير', 'ok');
        });
        document.getElementById('vig-dec').addEventListener('click', () => {
            const out = Crypto.VigenereEncrypt(App.state.vigenere.plain, App.state.vigenere.key);
            App.state.vigenere.plain = Crypto.VigenereDecrypt(out, App.state.vigenere.key);
            document.getElementById('vig-plain').value = App.state.vigenere.plain;
            renderVigenere();
            UI.toast('تم فك التشفير', 'ok');
        });
        document.getElementById('vig-example').addEventListener('click', () => {
            App.state.vigenere.plain = 'HELLO';
            App.state.vigenere.key = 'KEY';
            document.getElementById('vig-plain').value = 'HELLO';
            document.getElementById('vig-key').value = 'KEY';
            renderVigenere();
            UI.toast('HELLO + KEY → RIJVS', 'ok');
        });

        document.getElementById('vig-brute').addEventListener('click', () => {
            const wall = document.getElementById('vig-brute-wall');
            wall.innerHTML = '';
            const plain = App.state.vigenere.plain;
            const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
            let count = 0;
            const timer = setInterval(() => {
                if (count >= 40) { clearInterval(timer); return; }
                const k = letters[Math.floor(Math.random() * 26)] + letters[Math.floor(Math.random() * 26)] + letters[Math.floor(Math.random() * 26)];
                const cell = document.createElement('div');
                cell.className = 'brute-cell';
                let txt = '';
                try { txt = Crypto.VigenereEncrypt(plain, k).slice(0, 10); } catch (e) { txt = '—'; }
                cell.innerHTML = '<b>' + k + '</b><span>' + UI.escapeHTML(txt) + '</span>';
                wall.appendChild(cell);
                count++;
            }, 40);
            document.getElementById('vig-brute-est').textContent = 'مساحة المفتاح (3 أحرف): 26³ = 17,576. التقدير الكامل أسرع بكثير من العرض.';
        });
        document.getElementById('vig-brute-clear').addEventListener('click', () => {
            document.getElementById('vig-brute-wall').innerHTML = '';
        });

        /* ============================================================================
           HILL 2x2 VIEW
           ============================================================================ */
        function renderHill2() {
            const st = App.state.hill2;
            const K = st.K;
            let out = '', back = '', ok = true;
            try {
                out = Crypto.HillEncrypt(st.plain, K);
                back = Crypto.HillDecrypt(out, K);
            } catch (e) {
                ok = false;
                out = '—';
                back = '—';
            }
            UI.renderResult(document.getElementById('h2-out'), out, 'cipher', true);
            UI.renderResult(document.getElementById('h2-back'), back, 'plain', true);
            const det = Crypto.Determinant2x2(K);
            document.getElementById('h2-det').textContent = det;
            const inv = Crypto.ModInverse26(det);
            const badge = document.getElementById('h2-inv-badge');
            if (inv === -1) {
                badge.textContent = 'K⁻¹ غير موجود';
                badge.className = 'badge red';
            } else {
                badge.textContent = 'K⁻¹ موجود (det⁻¹=' + inv + ')';
                badge.className = 'badge green';
            }
            renderHill2Torus();
            renderHill2Heat();
        }

        function renderHill2Torus() {
            const wrap = document.getElementById('h2-torus');
            wrap.innerHTML = '';
            const size = 340, cx = size / 2, cy = size / 2, r = 130;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '340');
            const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
            circle.setAttribute('cx', cx); circle.setAttribute('cy', cy); circle.setAttribute('r', r);
            circle.setAttribute('fill', 'none'); circle.setAttribute('stroke', 'rgba(120,160,220,.2)');
            svg.appendChild(circle);
            for (let i = 0; i < 26; i++) {
                const ang = (i / 26) * Math.PI * 2 - Math.PI / 2;
                const x = cx + Math.cos(ang) * r, y = cy + Math.sin(ang) * r;
                const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                t.setAttribute('x', x); t.setAttribute('y', y);
                t.setAttribute('text-anchor', 'middle'); t.setAttribute('dominant-baseline', 'middle');
                t.setAttribute('font-size', '9'); t.setAttribute('fill', '#5b6a86');
                t.textContent = String.fromCharCode(65 + i);
                svg.appendChild(t);
            }
            const st = App.state.hill2;
            const plain = st.plain.toUpperCase().replace(/ /g, '');
            if (plain.length >= 2) {
                const p1 = plain.charCodeAt(0) - 65;
                const p2 = plain.charCodeAt(1) - 65;
                const [c1, c2] = Crypto.MultiplyMatrixVector2(st.K, [p1, p2]);
                // draw arrows
                function arrow(from, to, color) {
                    const a1 = (from / 26) * Math.PI * 2 - Math.PI / 2;
                    const a2 = (to / 26) * Math.PI * 2 - Math.PI / 2;
                    const x1 = cx + Math.cos(a1) * r, y1 = cy + Math.sin(a1) * r;
                    const x2 = cx + Math.cos(a2) * r, y2 = cy + Math.sin(a2) * r;
                    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
                    line.setAttribute('x1', x1); line.setAttribute('y1', y1);
                    line.setAttribute('x2', x2); line.setAttribute('y2', y2);
                    line.setAttribute('stroke', color);
                    line.setAttribute('stroke-width', '2');
                    line.setAttribute('filter', `drop-shadow(0 0 6px ${color})`);
                    line.style.strokeDasharray = '300';
                    line.style.strokeDashoffset = '300';
                    line.style.animation = 'drawVig .8s var(--ease) forwards';
                    svg.appendChild(line);
                }
                arrow(p1, c1, '#3ee6ff');
                arrow(p2, c2, '#b07cff');
                // dots
                [[p1, '#3ee6ff'], [p2, '#3ee6ff'], [c1, '#b07cff'], [c2, '#b07cff']].forEach(([idx, col], k) => {
                    const ang = (idx / 26) * Math.PI * 2 - Math.PI / 2;
                    const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
                    dot.setAttribute('cx', cx + Math.cos(ang) * r);
                    dot.setAttribute('cy', cy + Math.sin(ang) * r);
                    dot.setAttribute('r', '5');
                    dot.setAttribute('fill', col);
                    dot.style.animation = `bruteIn .4s ${k * 80}ms both`;
                    svg.appendChild(dot);
                });
            }
            const style = document.createElementNS('http://www.w3.org/2000/svg', 'style');
            style.textContent = '@keyframes drawVig{to{stroke-dashoffset:0}}';
            svg.appendChild(style);
            wrap.appendChild(svg);
        }

        function renderHill2Heat() {
            const wrap = document.getElementById('h2-heat');
            wrap.innerHTML = '';
            const K = App.state.hill2.K;
            const size = 200;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '200');
            const cell = size / 2;
            for (let i = 0; i < 2; i++) {
                for (let j = 0; j < 2; j++) {
                    const v = K[i][j];
                    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
                    rect.setAttribute('x', j * cell + 2);
                    rect.setAttribute('y', i * cell + 2);
                    rect.setAttribute('width', cell - 4);
                    rect.setAttribute('height', cell - 4);
                    rect.setAttribute('rx', 10);
                    rect.setAttribute('fill', `hsla(${190 + v * 4},70%,55%,.55)`);
                    svg.appendChild(rect);
                    const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                    t.setAttribute('x', j * cell + cell / 2); t.setAttribute('y', i * cell + cell / 2);
                    t.setAttribute('text-anchor', 'middle'); t.setAttribute('dominant-baseline', 'middle');
                    t.setAttribute('font-size', '24'); t.setAttribute('fill', '#fff'); t.setAttribute('font-weight', '700');
                    t.textContent = v;
                    svg.appendChild(t);
                }
            }
            wrap.appendChild(svg);
        }

        // hill2 inputs
        document.querySelectorAll('.h2-k').forEach(inp => {
            inp.addEventListener('input', UI.debounce(() => {
                const vals = [...document.querySelectorAll('.h2-k')].map(x => ((parseInt(x.value) || 0) % 26 + 26) % 26);
                App.state.hill2.K = [[vals[0], vals[1]], [vals[2], vals[3]]];
                renderHill2();
            }, 60));
        });
        document.getElementById('h2-plain').addEventListener('input', UI.debounce(e => {
            App.state.hill2.plain = e.target.value;
            renderHill2();
        }, 80));
        document.getElementById('h2-enc').addEventListener('click', () => {
            App.state.hill2.plain = document.getElementById('h2-plain').value;
            try {
                const out = Crypto.HillEncrypt(App.state.hill2.plain, App.state.hill2.K);
                renderHill2();
                UI.toast('تم التشفير: ' + out, 'ok');
            } catch (e) { UI.toast('خطأ: ' + e.message, 'err'); }
        });
        document.getElementById('h2-dec').addEventListener('click', () => {
            try {
                const out = Crypto.HillEncrypt(App.state.hill2.plain, App.state.hill2.K);
                App.state.hill2.plain = Crypto.HillDecrypt(out, App.state.hill2.K);
                document.getElementById('h2-plain').value = App.state.hill2.plain;
                renderHill2();
                UI.toast('تم فك التشفير', 'ok');
            } catch (e) { UI.toast('خطأ: ' + e.message, 'err'); }
        });
        document.getElementById('h2-example').addEventListener('click', () => {
            App.state.hill2.plain = 'HELP';
            App.state.hill2.K = [[3, 3], [2, 5]];
            document.getElementById('h2-plain').value = 'HELP';
            const inputs = document.querySelectorAll('.h2-k');
            [3, 3, 2, 5].forEach((v, i) => inputs[i].value = v);
            renderHill2();
            UI.toast('HELP → HIAT', 'ok');
        });
        document.getElementById('h2-random').addEventListener('click', () => {
            let K;
            do {
                K = [[Math.floor(Math.random() * 26), Math.floor(Math.random() * 26)],
                [Math.floor(Math.random() * 26), Math.floor(Math.random() * 26)]];
            } while (Crypto.ModInverse26(Crypto.Determinant2x2(K)) === -1);
            App.state.hill2.K = K;
            const inputs = document.querySelectorAll('.h2-k');
            [K[0][0], K[0][1], K[1][0], K[1][1]].forEach((v, i) => inputs[i].value = v);
            renderHill2();
            UI.toast('مصفوفة عشوائية قابلة للعكس', 'ok');
        });
        document.getElementById('h2-brute').addEventListener('click', () => {
            const wall = document.getElementById('h2-brute-wall');
            wall.innerHTML = '';
            const plain = App.state.hill2.plain;
            let count = 0;
            const timer = setInterval(() => {
                if (count >= 30) { clearInterval(timer); return; }
                let K;
                do {
                    K = [[Math.floor(Math.random() * 26), Math.floor(Math.random() * 26)],
                    [Math.floor(Math.random() * 26), Math.floor(Math.random() * 26)]];
                } while (Crypto.ModInverse26(Crypto.Determinant2x2(K)) === -1);
                const cell = document.createElement('div');
                cell.className = 'brute-cell';
                let txt = '';
                try { txt = Crypto.HillEncrypt(plain, K).slice(0, 10); } catch (e) { txt = '—'; }
                cell.innerHTML = '<b>' + K[0][0] + K[0][1] + K[1][0] + K[1][1] + '</b><span>' + UI.escapeHTML(txt) + '</span>';
                wall.appendChild(cell);
                count++;
            }, 50);
            document.getElementById('h2-brute-est').textContent = 'مساحة المفاتيح 2×2: 26⁴ = 456,976 (جزء منها قابل للعكس).';
        });
        document.getElementById('h2-brute-clear').addEventListener('click', () => {
            document.getElementById('h2-brute-wall').innerHTML = '';
        });
        document.getElementById('h2-aval-go').addEventListener('click', () => {
            const a = document.getElementById('h2-aval').value;
            const b = App.state.hill2.plain;
            const diffEl = document.getElementById('h2-diff');
            diffEl.innerHTML = '';
            try {
                const ca = Crypto.HillEncrypt(a, App.state.hill2.K);
                const cb = Crypto.HillEncrypt(b, App.state.hill2.K);
                const len = Math.max(ca.length, cb.length);
                for (let i = 0; i < len; i++) {
                    const cell = document.createElement('span');
                    cell.className = 'diff-cell ' + (ca[i] !== cb[i] ? 'diff' : 'same');
                    cell.textContent = ca[i] || '·';
                    diffEl.appendChild(cell);
                }
            } catch (e) { UI.toast('خطأ: ' + e.message, 'err'); }
        });

        /* ============================================================================
           HILL 3x3 VIEW
           ============================================================================ */
        function renderHill3() {
            const st = App.state.hill3;
            const K = st.K;
            let out = '', back = '', det = '—', invOk = false;
            try {
                out = Crypto.HillEncrypt3 ? Crypto.HillEncrypt3(st.plain, K, st.B) : hill3Encrypt(st.plain, K, st.B);
                back = hill3Decrypt(out, K, st.B);
                det = Crypto.Determinant(K, 3);
                invOk = Crypto.ModInverse26(det) !== -1;
            } catch (e) {
                out = '—';
                back = '—';
                invOk = false;
            }
            UI.renderResult(document.getElementById('h3-out'), out, 'cipher', true);
            UI.renderResult(document.getElementById('h3-back'), back, 'plain', true);
            const detBadge = document.getElementById('h3-det-badge');
            detBadge.textContent = 'det=' + det;
            const invBadge = document.getElementById('h3-inv-badge');
            invBadge.textContent = invOk ? 'K⁻¹ موجود' : 'K⁻¹ غير موجود';
            invBadge.className = 'badge ' + (invOk ? 'green' : 'red');
            renderHill3Heat();
            renderHill3Cube();
        }

        function hill3Encrypt(plaintext, K, B) {
            plaintext = plaintext.toUpperCase().replace(/ /g, '');
            if (plaintext.length % 3 !== 0) {
                throw new Error('الطول يجب أن يكون مضاعف 3 (لا يوجد حشو في هذه الخوارزمية)');
            }
            let result = '';
            for (let i = 0; i < plaintext.length; i += 3) {
                const P = Crypto.TextToVector(plaintext.slice(i, i + 3));
                const C = Crypto.EncryptVector(P, K, B);
                result += Crypto.VectorToText(C);
            }
            return result;
        }
        function hill3Decrypt(ciphertext, K, B) {
            ciphertext = ciphertext.toUpperCase().replace(/ /g, '');
            if (ciphertext.length % 3 !== 0) {
                throw new Error('الطول يجب أن يكون مضاعف 3');
            }
            let result = '';
            for (let i = 0; i < ciphertext.length; i += 3) {
                const C = Crypto.TextToVector(ciphertext.slice(i, i + 3));
                const P = Crypto.DecryptVector(C, K, B);
                result += Crypto.VectorToText(P);
            }
            return result;
        }

        function renderHill3Heat() {
            const wrap = document.getElementById('h3-heat');
            wrap.innerHTML = '';
            const K = App.state.hill3.K;
            const size = 240;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '240');
            const cell = size / 3;
            for (let i = 0; i < 3; i++) {
                for (let j = 0; j < 3; j++) {
                    const v = K[i][j];
                    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
                    rect.setAttribute('x', j * cell + 2);
                    rect.setAttribute('y', i * cell + 2);
                    rect.setAttribute('width', cell - 4);
                    rect.setAttribute('height', cell - 4);
                    rect.setAttribute('rx', 10);
                    rect.setAttribute('fill', `hsla(${190 + v * 4},70%,55%,.55)`);
                    svg.appendChild(rect);
                    const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                    t.setAttribute('x', j * cell + cell / 2); t.setAttribute('y', i * cell + cell / 2);
                    t.setAttribute('text-anchor', 'middle'); t.setAttribute('dominant-baseline', 'middle');
                    t.setAttribute('font-size', '22'); t.setAttribute('fill', '#fff'); t.setAttribute('font-weight', '700');
                    t.textContent = v;
                    svg.appendChild(t);
                }
            }
            wrap.appendChild(svg);
        }

        function renderHill3Cube() {
            const wrap = document.getElementById('h3-cube');
            wrap.innerHTML = '';
            const size = 340;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '340');
            const cx = size / 2, cy = size / 2, s = 90;
            const A = { x: cx, y: cy - s }, B = { x: cx + s, y: cy - s / 2 }, C = { x: cx + s, y: cy + s / 2 };
            const D = { x: cx, y: cy + s }, E = { x: cx - s, y: cy + s / 2 }, F = { x: cx - s, y: cy - s / 2 };
            [[A, B], [B, C], [C, D], [D, E], [E, F], [F, A], [A, D], [B, E], [C, F]].forEach(([p1, p2]) => {
                const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
                line.setAttribute('x1', p1.x); line.setAttribute('y1', p1.y);
                line.setAttribute('x2', p2.x); line.setAttribute('y2', p2.y);
                line.setAttribute('stroke', 'rgba(62,230,255,.35)');
                line.setAttribute('stroke-width', '1.5');
                svg.appendChild(line);
            });
            // project P and C
            const st = App.state.hill3;
            const plain = st.plain.toUpperCase().replace(/ /g, '');
            if (plain.length >= 3) {
                const P = Crypto.TextToVector(plain.slice(0, 3));
                const KP = Crypto.MultiplyMatrixVector3(st.K, P);
                const C = Crypto.EncryptVector(P, st.K, st.B);
                function proj(v) {
                    const x = ((v[0] / 25) * 2 - 1) * s * 0.7;
                    const y = ((v[1] / 25) * 2 - 1) * s * 0.7;
                    const z = ((v[2] / 25) * 2 - 1) * s * 0.3;
                    return { x: cx + x + z, y: cy - y + z };
                }
                const pts = [
                    { p: proj(P), col: '#3ee6ff', label: 'P' },
                    { p: proj(KP), col: '#b07cff', label: 'KP' },
                    { p: proj(C), col: '#ffcf5c', label: 'C' }
                ];
                pts.forEach((o, i) => {
                    const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
                    dot.setAttribute('cx', o.p.x); dot.setAttribute('cy', o.p.y); dot.setAttribute('r', '6');
                    dot.setAttribute('fill', o.col);
                    dot.setAttribute('filter', `drop-shadow(0 0 7px ${o.col})`);
                    dot.style.animation = `bruteIn .5s ${i * 150}ms both`;
                    svg.appendChild(dot);
                    const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                    t.setAttribute('x', o.p.x); t.setAttribute('y', o.p.y - 11);
                    t.setAttribute('text-anchor', 'middle'); t.setAttribute('font-size', '10');
                    t.setAttribute('fill', o.col);
                    t.textContent = o.label;
                    svg.appendChild(t);
                });
                // arrows between
                for (let i = 0; i < 2; i++) {
                    const p1 = pts[i].p, p2 = pts[i + 1].p;
                    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
                    line.setAttribute('x1', p1.x); line.setAttribute('y1', p1.y);
                    line.setAttribute('x2', p2.x); line.setAttribute('y2', p2.y);
                    line.setAttribute('stroke', 'rgba(255,207,92,.35)');
                    line.setAttribute('stroke-width', '1');
                    line.setAttribute('stroke-dasharray', '4 3');
                    svg.appendChild(line);
                }
            }
            wrap.appendChild(svg);
        }

        // hill3 inputs
        document.querySelectorAll('.h3-k').forEach(inp => {
            inp.addEventListener('input', UI.debounce(() => {
                const vals = [...document.querySelectorAll('.h3-k')].map(x => ((parseInt(x.value) || 0) % 26 + 26) % 26);
                App.state.hill3.K = [
                    [vals[0], vals[1], vals[2]],
                    [vals[3], vals[4], vals[5]],
                    [vals[6], vals[7], vals[8]]
                ];
                renderHill3();
            }, 60));
        });
        document.querySelectorAll('.h3-b').forEach(inp => {
            inp.addEventListener('input', UI.debounce(() => {
                const vals = [...document.querySelectorAll('.h3-b')].map(x => ((parseInt(x.value) || 0) % 26 + 26) % 26);
                App.state.hill3.B = vals;
                renderHill3();
            }, 60));
        });
        document.getElementById('h3-plain').addEventListener('input', UI.debounce(e => {
            App.state.hill3.plain = e.target.value;
            renderHill3();
        }, 80));
        document.getElementById('h3-enc').addEventListener('click', () => {
            App.state.hill3.plain = document.getElementById('h3-plain').value;
            try {
                const out = hill3Encrypt(App.state.hill3.plain, App.state.hill3.K, App.state.hill3.B);
                renderHill3();
                UI.toast('تم التشفير', 'ok');
            } catch (e) {
                UI.toast(e.message, 'err');
                const panel = document.getElementById('h3-out').closest('.panel');
                panel.classList.remove('shake'); void panel.offsetWidth; panel.classList.add('shake');
            }
        });
        document.getElementById('h3-dec').addEventListener('click', () => {
            try {
                const out = hill3Encrypt(App.state.hill3.plain, App.state.hill3.K, App.state.hill3.B);
                App.state.hill3.plain = hill3Decrypt(out, App.state.hill3.K, App.state.hill3.B);
                document.getElementById('h3-plain').value = App.state.hill3.plain;
                renderHill3();
                UI.toast('تم فك التشفير', 'ok');
            } catch (e) { UI.toast(e.message, 'err'); }
        });
        document.getElementById('h3-random').addEventListener('click', () => {
            const k = [[0, 0, 0], [0, 0, 0], [0, 0, 0]];
            Crypto.GKR(0, 0, k);
            App.state.hill3.K = k;
            const inputs = document.querySelectorAll('.h3-k');
            const flat = k.flat();
            flat.forEach((v, i) => inputs[i].value = v);
            renderHill3();
            UI.toast('مصفوفة GKR عشوائية', 'ok');
        });
        document.getElementById('h3-gkr').addEventListener('click', () => {
            const k = [[0, 0, 0], [0, 0, 0], [0, 0, 0]];
            Crypto.GKR(0, 0, k);
            App.state.hill3.K = k;
            const inputs = document.querySelectorAll('.h3-k');
            k.flat().forEach((v, i) => inputs[i].value = v);
            renderHill3();
        });
        document.getElementById('h3-badpad').addEventListener('click', () => {
            App.state.hill3.plain = 'HELLO';
            document.getElementById('h3-plain').value = 'HELLO';
            renderHill3();
            UI.toast('الطول 5 ليس مضاعف 3 — خطأ واضح كما في السودوكود', 'err');
            const panel = document.getElementById('h3-out').closest('.panel');
            panel.classList.remove('shake'); void panel.offsetWidth; panel.classList.add('shake');
        });
        document.getElementById('h3-brute').addEventListener('click', () => {
            const wall = document.getElementById('h3-brute-wall');
            wall.innerHTML = '';
            const plain = App.state.hill3.plain;
            let count = 0;
            const timer = setInterval(() => {
                if (count >= 20) { clearInterval(timer); return; }
                const k = [[0, 0, 0], [0, 0, 0], [0, 0, 0]];
                Crypto.GKR(0, 0, k);
                const B = [0, 0, 0]; Crypto.GBR(0, B);
                const cell = document.createElement('div');
                cell.className = 'brute-cell';
                let txt = '';
                try { txt = hill3Encrypt(plain, k, B).slice(0, 9); } catch (e) { txt = '—'; }
                cell.innerHTML = '<b>' + k.flat().slice(0, 3).join('') + '</b><span>' + UI.escapeHTML(txt) + '</span>';
                wall.appendChild(cell);
                count++;
            }, 70);
            document.getElementById('h3-brute-est').textContent = 'مساحة المفاتيح 3×3 + B: 26⁹ × 26³ = 26¹² ≈ 9.5×10¹⁶.';
        });
        document.getElementById('h3-brute-clear').addEventListener('click', () => {
            document.getElementById('h3-brute-wall').innerHTML = '';
        });
        document.getElementById('h3-aval-go').addEventListener('click', () => {
            const a = document.getElementById('h3-aval').value;
            const b = App.state.hill3.plain;
            const diffEl = document.getElementById('h3-diff');
            diffEl.innerHTML = '';
            try {
                const ca = hill3Encrypt(a, App.state.hill3.K, App.state.hill3.B);
                const cb = hill3Encrypt(b, App.state.hill3.K, App.state.hill3.B);
                const len = Math.max(ca.length, cb.length);
                for (let i = 0; i < len; i++) {
                    const cell = document.createElement('span');
                    cell.className = 'diff-cell ' + (ca[i] !== cb[i] ? 'diff' : 'same');
                    cell.textContent = ca[i] || '·';
                    diffEl.appendChild(cell);
                }
            } catch (e) { UI.toast(e.message, 'err'); }
        });

        /* ============================================================================
           COMPARE VIEW
           ============================================================================ */
        function renderCompare() {
            const bars = document.getElementById('cmp-bars');
            bars.innerHTML = '';
            const data = [
                { name: 'قيصر', space: 26, color: 'cy', diff: 0.1, pad: 'لا' },
                { name: 'أفين', space: 312, color: 'cy', diff: 0.15, pad: 'لا' },
                { name: 'فيجينير', space: 26 * 26 * 26, color: 'pu', diff: 0.4, pad: 'لا' },
                { name: 'هيل 2×2', space: Math.pow(26, 4), color: 'go', diff: 0.7, pad: 'نعم (X)' },
                { name: 'هيل 3×3+B', space: Math.pow(26, 12), color: 'go', diff: 0.95, pad: 'لا (خطأ)' }
            ];
            const maxSpace = Math.log10(Math.pow(26, 12));
            data.forEach(d => {
                const row = document.createElement('div');
                row.className = 'cmp-row';
                const label = document.createElement('div');
                label.className = 'cmp-label';
                label.textContent = d.name;
                const bar = document.createElement('div');
                bar.className = 'cmp-bar';
                const fill = document.createElement('div');
                fill.className = 'cmp-fill ' + d.color;
                const pct = Math.max(4, (Math.log10(d.space) / maxSpace) * 100);
                fill.style.width = '0';
                fill.textContent = d.space.toLocaleString('en-US');
                bar.appendChild(fill);
                row.appendChild(label);
                row.appendChild(bar);
                bars.appendChild(row);
                setTimeout(() => { fill.style.width = pct + '%'; }, 50);
            });
            // meter
            const meter = document.getElementById('cmp-meter');
            meter.innerHTML = '';
            const big = Math.pow(26, 12);
            const fill = document.createElement('div');
            fill.className = 'meter';
            fill.innerHTML = '<div class="fill" style="width:0%"></div>';
            meter.appendChild(fill);
            const info = document.createElement('div');
            info.className = 'small';
            info.style.marginTop = '10px';
            info.textContent = 'أقوى مساحة (هيل 3×3+B): 26¹² ≈ 9.5×10¹⁶ مفتاحاً. بسرعة 10⁹ مفتاح/ثانية ≈ 3 سنوات.';
            meter.appendChild(info);
            setTimeout(() => { fill.querySelector('.fill').style.width = '92%'; }, 100);
            // galaxy
            renderGalaxy();
        }

        function renderGalaxy() {
            const wrap = document.getElementById('cmp-galaxy');
            wrap.innerHTML = '';
            const w = 600, h = 300;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
            svg.setAttribute('width', '100%'); svg.setAttribute('height', '300');
            const algos = ['caesar', 'affine', 'vigenere', 'hill2', 'hill3'];
            const colors = ['#3ee6ff', '#19b8d8', '#b07cff', '#ffcf5c', '#e0a82e'];
            const samples = 120;
            for (let s = 0; s < samples; s++) {
                const ai = s % algos.length;
                let x, y;
                if (ai === 0) { x = 60 + Math.random() * 80; y = 150 + (Math.random() - 0.5) * 120; }
                else if (ai === 1) { x = 180 + Math.random() * 80; y = 150 + (Math.random() - 0.5) * 120; }
                else if (ai === 2) { x = 300 + Math.random() * 80; y = 150 + (Math.random() - 0.5) * 120; }
                else if (ai === 3) { x = 420 + Math.random() * 80; y = 150 + (Math.random() - 0.5) * 120; }
                else { x = 540 + Math.random() * 40; y = 150 + (Math.random() - 0.5) * 120; }
                const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
                dot.setAttribute('cx', x); dot.setAttribute('cy', y); dot.setAttribute('r', 3);
                dot.setAttribute('fill', colors[ai]);
                dot.setAttribute('opacity', 0.7);
                dot.style.animation = `bruteIn .4s ${s * 8}ms both`;
                dot.addEventListener('mouseenter', e => UI.showTip(e.clientX, e.clientY, ['قيصر', 'أفين', 'فيجينير', 'هيل 2×2', 'هيل 3×3+B'][ai]));
                dot.addEventListener('mouseleave', UI.hideTip);
                svg.appendChild(dot);
            }
            wrap.appendChild(svg);
        }

        /* ============================================================================
           فك التشفير المباشر — حقل النص الرئيسي هو مصدر فك التشفير
           ============================================================================ */
        document.addEventListener('click', function (e) {
            const decryptButton = e.target.closest('.btn.purple');
            if (!decryptButton) return;

            const id = decryptButton.id;
            let ciphertext, plaintext;

            try {
                if (id === 'caesar-dec') {
                    ciphertext = document.getElementById('caesar-plain').value;
                    plaintext = Crypto.CaesarDecrypt(ciphertext, App.state.caesar.key);
                    App.state.caesar.plain = ciphertext;
                    UI.renderResult(document.getElementById('caesar-out'), plaintext, 'plain', true);
                    UI.renderResult(document.getElementById('caesar-back'), plaintext, 'plain', true);
                } else if (id === 'affine-dec') {
                    ciphertext = document.getElementById('affine-plain').value;
                    plaintext = Crypto.AffineDecrypt(ciphertext, App.state.affine.a, App.state.affine.b);
                    App.state.affine.plain = ciphertext;
                    UI.renderResult(document.getElementById('affine-out'), plaintext, 'plain', true);
                    UI.renderResult(document.getElementById('affine-back'), plaintext, 'plain', true);
                } else if (id === 'vig-dec') {
                    ciphertext = document.getElementById('vig-plain').value;
                    plaintext = Crypto.VigenereDecrypt(ciphertext, App.state.vigenere.key);
                    App.state.vigenere.plain = ciphertext;
                    UI.renderResult(document.getElementById('vig-out'), plaintext, 'plain', true);
                    UI.renderResult(document.getElementById('vig-back'), plaintext, 'plain', true);
                } else if (id === 'h2-dec') {
                    ciphertext = document.getElementById('h2-plain').value.toUpperCase().replace(/ /g, '');
                    if (ciphertext.length % 2 !== 0) throw new Error('طول النص المشفّر يجب أن يكون زوجياً');
                    plaintext = Crypto.HillDecrypt(ciphertext, App.state.hill2.K);
                    App.state.hill2.plain = ciphertext;
                    UI.renderResult(document.getElementById('h2-out'), plaintext, 'plain', true);
                    UI.renderResult(document.getElementById('h2-back'), plaintext, 'plain', true);
                } else if (id === 'h3-dec') {
                    ciphertext = document.getElementById('h3-plain').value.toUpperCase().replace(/ /g, '');
                    plaintext = hill3Decrypt(ciphertext, App.state.hill3.K, App.state.hill3.B);
                    App.state.hill3.plain = ciphertext;
                    UI.renderResult(document.getElementById('h3-out'), plaintext, 'plain', true);
                    UI.renderResult(document.getElementById('h3-back'), plaintext, 'plain', true);
                } else {
                    return;
                }

                e.preventDefault();
                e.stopImmediatePropagation();
                UI.toast('تم فك التشفير من حقل النص الأساسي', 'ok');
            } catch (err) {
                e.preventDefault();
                e.stopImmediatePropagation();
                UI.toast('تعذّر فك التشفير: ' + err.message, 'err');
            }
        }, true);

        /* ============================================================================
           INIT
           ============================================================================ */
        (function init() {
            // set initial inputs
            document.getElementById('caesar-plain').value = App.state.caesar.plain;
            document.getElementById('affine-plain').value = App.state.affine.plain;
            document.getElementById('vig-plain').value = App.state.vigenere.plain;
            document.getElementById('vig-key').value = App.state.vigenere.key;
            document.getElementById('h2-plain').value = App.state.hill2.plain;
            document.getElementById('h3-plain').value = App.state.hill3.plain;
            // initial render
            renderCaesar();
            UI.toast('مرحباً — الخزنة الرقمية جاهزة', 'ok');
        })();
