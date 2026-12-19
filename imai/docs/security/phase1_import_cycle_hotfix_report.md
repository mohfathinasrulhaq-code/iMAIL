# iMAI — Phase 1 Import Cycle Hotfix Report

**Date:** 2026-12-18  
**Scope:** Phase 1 — Server Foundation targeted hotfix (import cycle + Go dependency integrity inspection)  
**Checkpoints:**
- `.checkpoints/imai_pre_remediation_phase1.tar.gz` (preserved)
- `.checkpoints/imai_pre_additional_remediation_abc.tar.gz` (preserved)
- `.checkpoints/imai_pre_import_cycle_hotfix.tar.gz` (new checkpoint created before this hotfix)

---

## 1. Root Cause Import Cycle
Pemindaian graf dependency seluruh 32 file Go di `/imai/services/api/` (non-test maupun test) mengonfirmasi **tepat satu** import cycle:

```text
internal/audit -> internal/auth -> internal/audit
```

Penyebabnya adalah `internal/audit/handler.go` (29 baris) berada di dalam package inti `internal/audit` dan mengimpor `internal/auth` hanya untuk memanggil `auth.GetPrincipal(r.Context())`, sementara `internal/auth/service.go` (beserta `backups`, `employees`, `organization`, `pairing`, `rbac`) mengimpor `internal/audit` untuk mencatat log audit.

`internal/audit/service.go` sendiri tidak memiliki ketergantungan pada `internal/auth` (hanya `internal/database`).

---

## 2. Arsitektur Sebelum dan Sesudah

**Sebelum:**
```text
internal/audit (service.go + handler.go) -> [internal/auth, internal/database, internal/httpx]
internal/auth                            -> [internal/audit, internal/cache, internal/database, internal/httpx]
```

**Sesudah (strict DAG — 0 import cycle):**
```text
internal/audit     (service.go) -> [internal/database]
internal/auth                   -> [internal/audit, internal/cache, internal/database, internal/httpx]
internal/audithttp (handler.go) -> [internal/audit, internal/auth, internal/httpx]
cmd/server                      -> [..., internal/audit, internal/audithttp, internal/auth, ...]
```

---

## 3. Daftar File yang Berubah
- **Dibuat:** `imai/services/api/internal/audithttp/handler.go`
- **Dihapus:** `imai/services/api/internal/audit/handler.go`
- **Diubah:** `imai/services/api/cmd/server/main.go`
- **Laporan baru:** `imai/docs/security/phase1_import_cycle_hotfix_report.md`

Tidak ada perubahan pada `go.mod`, `internal/audit/service.go`, `internal/auth/*`, `backups`, `employees`, `organization`, `pairing`, `rbac`, `openapi.yaml`, `deploy/*`, maupun migrasi `0001`–`0004`.

---

## 4. Alasan Setiap Perubahan
- `internal/audithttp/handler.go`: memisahkan HTTP handler `ListLogs` dari package inti `internal/audit` sehingga `internal/audit` bebas dari ketergantungan `internal/auth`, tanpa membuat interface/abstraksi `any` yang tidak perlu. Ditambahkan guard defensif `if p == nil` yang mengembalikan HTTP `401 AUTH_REQUIRED`.
- `internal/audit/handler.go`: dihapus agar tidak ada duplikasi `audit.Handler` yang mempertahankan cycle.
- `cmd/server/main.go`: mengimpor `internal/audithttp` dan mengubah `auditH := &audit.Handler{Service: auditSvc}` menjadi `auditH := &audithttp.Handler{Service: auditSvc}`. Seluruh rute (`/api/v1/audit-logs`, `/api/v1/admin/audit-logs`) dan middleware (`authMW.RequireAuth` + `authMW.RequirePermission("audit.read", true)`) tetap identik.

---

## 5–9. Hasil Perintah Go Toolchain (Jujur & Terpisah)

Toolchain `go` dan `govulncheck` **tidak terpasang** di container ini (`which go govulncheck` kosong), sehingga perintah berikut **tidak dapat dieksekusi** di sini:

| Perintah | Status | Keterangan |
|---|---|---|
| `go mod tidy` | **BLOCKED / PENDING HOST VALIDATION** | `go` binary tidak tersedia di container; `go.sum` **belum dibuat** dan tidak boleh dipalsukan. |
| `go vet ./...` | **BLOCKED / PENDING HOST VALIDATION** | `go` binary tidak tersedia di container. |
| `go build ./...` | **BLOCKED / PENDING HOST VALIDATION** | `go` binary tidak tersedia di container. |
| `go test ./...` | **BLOCKED / PENDING HOST VALIDATION** | `go` binary tidak tersedia di container. |
| `go test -race ./...` | **BLOCKED / PENDING HOST VALIDATION** | `go` binary tidak tersedia di container. |
| `govulncheck ./...` | **BLOCKED / PENDING HOST VALIDATION** | `govulncheck` binary tidak tersedia di container. |

### Pemeriksaan Statis yang Benar-Benar Dijalankan (PASS)
- **Deteksi import cycle Python (DFS) pada 32 file Go:**
  - `CYCLES_NON_TEST: []`
  - `CYCLES_INCL_TEST: []`
  - `STALE_AUDIT_HANDLER_REFS: []`
- **Audit `go.mod` vs import eksternal:**
  - 8 module di `go.mod`, `DECLARED_UNUSED_DIRECTLY: []`, `UNDECLARED_IN_GO_MOD: []`, `GO_MOD_HAS_REPLACE: False`.
- **Pemindaian leksikal bracket/brace/paren pada 32 file Go:** `GO_ERRORS=[]`.
- **Middleware audit di `cmd/server/main.go`:** `authMW.RequirePermission("audit.read", true)` tetap terpasang pada `/audit-logs` dan `/admin/audit-logs`.

---

## 10. Status Security Regression
Karena hanya `audit.Handler` yang dipindahkan ke `internal/audithttp` dan wired di `cmd/server/main.go`, tidak ada perubahan pada logika keamanan berikut:
- **Finding A (Redis Fail-Closed):** Utuh — tidak ada file `cache/redis.go`, `auth/service.go`, atau `pairing/handler.go` yang disentuh.
- **Finding B (Audit Hash-Chain v2):** Utuh — `internal/audit/service.go` dan `service_test.go` tidak disentuh (`imai-audit-v2`, UUID pra-alokasi, timestamp mikrodetik, `VerifyEntries`/`VerifyChain`, kompatibilitas legacy v1, Ed25519 checkpoint; external checkpoint storage tetap belum aktif).
- **Finding C (`SECURITY DEFINER` / `imai_lookup_owner`):** Utuh — migrasi `0004` dan `03_roles_and_grants.sh` tidak disentuh.
- **Additional Review (Backup, MinIO, Restore Checksum, MFA burn-on-attempt):** Utuh — tidak ada file terkait yang disentuh.

---

## 11. Daftar Validasi yang Belum Dapat Dijalankan (`PENDING HOST VALIDATION`)
Pada host Linux dengan Go 1.23+, jalankan di `/imai/services/api/`:
1. `go mod tidy` (verifikasi pembuatan `go.sum` dan audit perubahan `go.mod`)
2. `go vet ./...`
3. `go build ./...`
4. `go test ./...`
5. `go test -race ./...`
6. `govulncheck ./...` (jika terpasang)
7. Seluruh validasi host Linux yang sudah tercatat di `docs/security/phase1_additional_remediation_report.md` (Docker Compose, PostgreSQL `0001`–`0004`, `verify_security_definer_and_rls.sql`, Redis-down `503`, backup/restore `age`, Trivy).

---

## 12. Konfirmasi Checkpoint, Migrasi & Artefak Phase 0
- **Checkpoints utuh (3 file):** `imai_pre_remediation_phase1.tar.gz`, `imai_pre_additional_remediation_abc.tar.gz`, `imai_pre_import_cycle_hotfix.tar.gz`.
- **Migrasi `0001`–`0004` tidak berubah (ukuran byte identik):** `0001` (`43252`), `0002` (`4468`), `0003` (`5346`), `0004` (`8179`).
- **Artefak Phase 0 utuh:** terverifikasi ada (`phase0_feasibility_report.md`, `threat_model_phase0.md`, `websocket_protocol.md`, `packages/crypto-core-rust/Cargo.toml`, `apps/mobile/lib/core/security/crypto_bridge_contract.dart`).

---

## 13. Konfirmasi Scope Phase
- **Phase 2 belum dimulai.** Tidak ada fitur komunikasi/chat/DM/call yang ditambahkan.
- **Status keseluruhan:** Import cycle telah dihilangkan secara struktural; `go.sum` dan kompilasi Go aktual tetap **`PENDING HOST VALIDATION`**, sehingga iMAI **belum** diklaim lulus kompilasi host maupun siap produksi.
