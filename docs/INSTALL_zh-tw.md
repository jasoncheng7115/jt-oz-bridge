# 安裝 jt-oz-bridge

[English](INSTALL.md) · 繁體中文 · [日本語](INSTALL_ja.md) · [升級](UPGRADE_zh-tw.md) · [移除](UNINSTALL_zh-tw.md) · [總覽](../README_zh-tw.md)

本指南說明如何在已執行 OpenCode 的 Linux 主機上，把橋接安裝成 systemd 服務；可從網路安裝，也可用離線（隔離網路）套件包安裝。jt-oz-bridge `0.1.5` 是**開發預覽版**：完整的真人與手機驗收尚未完成，請先用拋棄式的 OpenCode 專案開始。

橋接永遠不會安裝、啟動、重啟或升級 OpenCode，永遠不讀 OpenCode 的資料庫，也不會為了繞過問題而建立或複製 session。安裝過程中也請維持這些原則。

## 快速安裝

在已執行 OpenCode 的主機上做三步。

**1. 安裝。** 每個版本都附有安裝包 `jt-oz-bridge-<version>.tar.gz`，裡面有 wheel、它的 SBOM、鎖定雜湊的相依套件、systemd units 和 `install.py`：

```sh
VERSION=0.1.5
BASE=https://github.com/jasoncheng7115/jt-oz-bridge/releases/download/v$VERSION
curl -fL -O "$BASE/jt-oz-bridge-$VERSION.tar.gz" -O "$BASE/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf jt-oz-bridge-$VERSION.tar.gz && cd jt-oz-bridge-$VERSION
sudo ./install.py
```

`install.py` 先用安裝包的 `SHA256SUMS` 核對每個檔案，再建立 `jtoz` 帳號、版本 venv、一份簡短的設定、加密金鑰與資料庫，然後啟動服務（即下方第 3 到第 10 節）。`sudo ./install.py --plan` 列出同樣的步驟，不做任何變更。已存在的設定、金鑰與 unit 檔都會保留；它和橋接一樣，永遠不碰 OpenCode。它提醒時請備份 `/etc/jt-oz-bridge/secrets/master.key`。

**2. 連接 Zulip。** 先在 Zulip 建立沒有管理員權限的 generic bot，以及一個只有 bot 和可使用者的私人頻道。安裝程式問「Connect Zulip now?」時按 Enter，或之後再執行 `sudo /opt/jt-oz-bridge/install.py zulip`。它會詢問 Zulip 網址、bot 的 email、頻道名稱與 bot 的 API 金鑰，只用 GET 請求檢查，並自己把頻道與使用者 ID 寫進設定（[詳細說明](#zulip)）。

**3. 連接 OpenCode。** 新主機還無法用現有工具完成，見 [OpenCode](#opencode)。

這些步驟都不必手動編輯設定檔。`install.py` 寫出的設定只有金鑰檔的位置，其他設定都用預設值。安裝包裡的 `config.example.toml` 列出所有設定，要改哪一項才加那一行。

**之後要改設定。** `sudo /opt/jt-oz-bridge/install.py settings` 用白話列出設定；在終端機上可以依編號修改常用的幾項：預設語言、時區、資料保留多久，以及關閉 runtime 功能。`--set KEY=VALUE` 可在腳本裡做同樣的事，`--plan` 只顯示變更。它會驗證結果、保留原本的檔案並重新啟動 Bridge；Bridge 沒有恢復時會放回原本的檔案（[維運](OPERATIONS_SOP_zh-tw.md#設定)）。

**語言。** `install.py` 可以用英文、繁體中文或日文說明。它依 `--lang en|zh-TW|ja`；沒有指定時，看 `JTOZ_LANG`、`LC_ALL`、`LC_MESSAGES`、`LANG` 中第一個有設定的（`zh_TW` 或 `zh_Hant` 為繁體中文，`ja` 為日文，其他都用英文）。指令、設定鍵、ID 與代碼名稱維持原樣，`status --json` 也維持英文。

**離線安裝。** 在一台架構相同、可連網的機器上解開安裝包，執行 `./install.py download --with-python --with-uv`。它會加入相依套件的 wheel、CPython 3.13 與 `uv`，並重寫 `SHA256SUMS`。把整個目錄帶到主機上執行 `sudo ./install.py`，不需要網路。

**升級。** 用新版本的安裝包照同樣方式執行，就會升級已安裝的橋接，詳見[升級](UPGRADE_zh-tw.md#快速升級)。

以下各節是同樣步驟的手動做法，供檢閱，或用在不適合跑腳本的主機上。

## 1. 需求

| 項目 | 需求 |
|---|---|
| 主機 | 使用 systemd 的 Linux，x86_64。開發環境為 Ubuntu 24.04；其他架構尚未驗證。 |
| Python | CPython 3.13，服務帳號必須能讀取，且**不可**放在 `/root` 或 `/home` 之下（單元設定了 `ProtectHome=true`）。發行版套件或放在共用目錄的 uv 管理 Python 皆可，見第 4 節。 |
| 工具 | `uv`（建議）或 `pip`、`sha256sum`、`curl`，安裝時需要 root 權限。 |
| OpenCode | 已用自己的作業系統帳號執行、只在 loopback 監聽的 OpenCode 伺服器（V2 API；開發時使用 2.0.32，見[相容性](COMPATIBILITY_zh-tw.md)）。橋接會鎖定驗證時的確切版本。 |
| Zulip | 可建立 bot 與私人頻道的自架 Zulip 伺服器（開發時使用 12.3）。 |
| 資源 | 橋接單元的記憶體上限為 1 GiB。請為資料庫、加密附件與備份預留磁碟空間（附件預設配額 2 GiB）。 |

## 2. 預設目錄配置

| 路徑 | 內容 | 擁有者與權限 |
|---|---|---|
| `/opt/jt-oz-bridge/releases/<wheel-sha256>/` | 每個版本一個目錄：wheel、`requirements.txt`、SBOM、checksum 與 `venv/` | `root:jtoz`，目錄 755、檔案 644 |
| `/opt/jt-oz-bridge/` | 輔助腳本（`owner-probe.py`、`directory-probe.py`、`bridge-notice.py`、`bridge-standby.py`）與選用的共用 Python | `root`，755／644 |
| `/etc/jt-oz-bridge/config.toml` | 設定檔 | `root:jtoz`，640 |
| `/etc/jt-oz-bridge/secrets/` | 加密金鑰、Zulip bot API 金鑰、OpenCode 憑證 | `jtoz:jtoz`，目錄 700、檔案 600 |
| `/var/lib/jt-oz-bridge/` | 狀態：`bridge.db` 與 `artifacts/` | `jtoz:jtoz`，700 |
| `/etc/systemd/system/` | 來自 `ops/server/` 的單元與 drop-in | `root`，644 |
| `/usr/local/bin/jt-oz-bridge` | 指向使用中版本 CLI 的符號連結 | `root` |

`jtoz` 是隨附單元使用的服務帳號。以上為預設路徑；若要更改，單元與設定檔必須一起修改。狀態目錄與密鑰不可放在同步或網路檔案系統（Nextcloud、NFS、SMB）上。

除非另有說明，本指南的指令都在 root shell（`sudo -i`）中、以一般 umask 執行：

```sh
umask 022
export UV_LINK_MODE=copy   # venv files are copies, not hard links into root's uv cache
```

## 3. 服務帳號與目錄

```sh
useradd --system --user-group --home-dir /var/lib/jt-oz-bridge --no-create-home \
  --shell /usr/sbin/nologin jtoz
install -d -o root -g root -m 755 /opt/jt-oz-bridge /opt/jt-oz-bridge/releases
install -d -o root -g jtoz -m 750 /etc/jt-oz-bridge
install -d -o jtoz -g jtoz -m 700 /etc/jt-oz-bridge/secrets /var/lib/jt-oz-bridge
```

## 4. Python 3.13

若發行版的 Python 是 3.13，直接使用：

```sh
PY=/usr/bin/python3.13
"$PY" --version
```

否則把 uv 管理的 Python 安裝到共用目錄（線上），或解開離線套件包中的 Python（第 5.2 節）：

```sh
uv python install 3.13 --install-dir /opt/jt-oz-bridge/python
chmod -R go+rX /opt/jt-oz-bridge/python
PY=$(echo /opt/jt-oz-bridge/python/cpython-3.13.*/bin/python3.13)
"$PY" --version
```

## 5. 取得版本檔案

一個版本包含 wheel、以雜湊鎖定的 `requirements.txt`、SBOM `jt-oz-bridge-<version>.sbom.cdx.json`（CycloneDX 1.5），以及提供設定範例與 systemd 單元的原始碼封存檔。請在任何有網路、`git` 與 `uv` 的機器上產生：

```sh
git clone https://github.com/jasoncheng7115/jt-oz-bridge.git
cd jt-oz-bridge
git checkout <release tag or commit>
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
OUT=../jt-oz-bridge-$VERSION
mkdir "$OUT"
uv build --wheel --out-dir "$OUT"
uv export --frozen --no-dev --no-emit-project --no-header --format requirements-txt \
  -o "$OUT/requirements.txt"
git archive --format=tar.gz --prefix=jt-oz-bridge-src/ -o "$OUT/jt-oz-bridge-src.tar.gz" HEAD
```

每個 GitHub release 都附有 wheel、它的 `jt-oz-bridge-<version>.sbom.cdx.json` 與 `SHA256SUMS`；請把那個 wheel 與那份 SBOM 一起安裝。若是自己建的 wheel，先在同一份 checkout 上跑完整測試（以非 root 帳號），再從它產生 SBOM：

```sh
uv sync --locked --python 3.13
uv run --no-sync python -m scripts.make_sbom --uv uv \
  --wheel "$OUT/jt_oz_bridge-$VERSION-py3-none-any.whl" \
  --output "$OUT/jt-oz-bridge-$VERSION.sbom.cdx.json"
```

若執行環境中有任何鎖定的執行期相依套件版本不符，`make_sbom` 會失敗。

### 5.1 線上目標主機

寫入 checksum，再把整個目錄複製到目標主機：

```sh
(cd "$OUT" && sha256sum *.whl requirements.txt *.sbom.cdx.json *.tar.gz > SHA256SUMS)
```

### 5.2 離線（隔離網路）套件包

在可連網的機器上，再為**目標主機**的平台與 Python 下載所有相依套件的 wheel。下載時會強制比對 `requirements.txt` 中的雜湊：

```sh
uv venv --seed --python 3.13 ../dl-tools        # a throwaway venv that has pip
mkdir "$OUT/wheels"
../dl-tools/bin/python -m pip download --require-hashes --only-binary=:all: \
  --implementation cp --python-version 3.13 --abi cp313 --abi abi3 --abi none \
  --platform manylinux_2_28_x86_64 --platform manylinux_2_17_x86_64 \
  --platform manylinux2014_x86_64 --platform any \
  -r "$OUT/requirements.txt" -d "$OUT/wheels"
```

`manylinux_2_28` 的 wheel 需要目標主機的 glibc 為 2.28 以上。其他架構請替換平台標籤中的 `x86_64`（尚未驗證）。

若目標主機沒有 Python 3.13 或 `uv`，也一起帶過去。以下指令取得的是執行機器本身的版本，請在與目標主機相同架構的機器上執行：

```sh
uv python install 3.13 --install-dir ../py313
tar -C ../py313 -czf "$OUT/cpython-3.13-linux-x86_64.tar.gz" .
cp "$(command -v uv)" "$OUT/uv"
```

接著為所有檔案寫入 checksum，再用核准的媒體把目錄搬到目標主機：

```sh
(cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
```

套件包內容如下：

```text
jt-oz-bridge-<version>/
├── jt_oz_bridge-<version>-py3-none-any.whl
├── requirements.txt                    # hash-locked runtime dependencies
├── jt-oz-bridge-<version>.sbom.cdx.json
├── jt-oz-bridge-src.tar.gz             # config.example.toml, ops/server/ units and helpers
├── wheels/                             # dependency wheels for the target
├── cpython-3.13-linux-x86_64.tar.gz    # optional
├── uv                                  # optional
└── SHA256SUMS
```

在沒有 Python 3.13 的離線目標主機上，用以下指令把帶來的 Python 解到共用目錄，取代第 4 節的線上指令：

```sh
install -d -m 755 /opt/jt-oz-bridge/python
tar -xzf cpython-3.13-linux-x86_64.tar.gz -C /opt/jt-oz-bridge/python
chmod -R go+rX /opt/jt-oz-bridge/python
PY=$(echo /opt/jt-oz-bridge/python/cpython-3.13.*/bin/python3.13)
```

## 6. 安裝版本

在目標主機上，進入複製過來的版本目錄：

```sh
cd /path/to/jt-oz-bridge-<version>
sha256sum -c SHA256SUMS
VERSION=0.1.5
WHEEL=jt_oz_bridge-$VERSION-py3-none-any.whl
SHA=$(sha256sum "$WHEEL" | cut -d' ' -f1)
R=/opt/jt-oz-bridge/releases/$SHA
test ! -e "$R"            # a release directory is never reused
install -d -m 755 "$R"
cp "$WHEEL" requirements.txt "jt-oz-bridge-$VERSION.sbom.cdx.json" SHA256SUMS "$R/"
```

**線上**：先安裝鎖定的相依套件，再以不含相依套件的方式安裝 wheel：

```sh
uv venv --python "$PY" "$R/venv"
uv pip install --python "$R/venv/bin/python" --require-hashes -r "$R/requirements.txt"
uv pip install --python "$R/venv/bin/python" --no-deps "$R/$WHEEL"
```

**離線**：只從套件包安裝（若有帶 `uv`，請用 `./uv`）：

```sh
uv venv --offline --python "$PY" "$R/venv"
uv pip install --offline --no-index --find-links ./wheels \
  --python "$R/venv/bin/python" --require-hashes -r "$R/requirements.txt"
uv pip install --offline --no-index --python "$R/venv/bin/python" --no-deps "$R/$WHEEL"
```

若使用 `pip` 而非 `uv`，同樣的離線安裝（含建立 venv）如下：

```sh
"$PY" -m venv "$R/venv"
"$R/venv/bin/pip" install --no-index --find-links ./wheels --require-hashes -r "$R/requirements.txt"
"$R/venv/bin/pip" install --no-index --no-deps "$R/$WHEEL"
```

接著把版本交給服務群組，並讓主機上可以使用 CLI：

```sh
chown -R root:jtoz "$R"
chmod -R go+rX "$R"
ln -sfn "$R/venv/bin/jt-oz-bridge" /usr/local/bin/jt-oz-bridge
```

## 7. 驗證 SBOM

SBOM 必須指名這個確切的 wheel，且列出的第三方套件必須與版本 venv 中實際安裝的完全相同：

```sh
F=$(mktemp)
uv pip freeze --python "$R/venv/bin/python" | grep -v '^jt-oz-bridge' > "$F"
"$R/venv/bin/python" -I - "$R/jt-oz-bridge-$VERSION.sbom.cdx.json" "$SHA" "$F" <<'PY'
import json, re, sys
bom = json.load(open(sys.argv[1]))
assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
assert bom["metadata"]["component"]["hashes"] == [{"alg": "SHA-256", "content": sys.argv[2]}], "wheel hash"
norm = lambda name: re.sub(r"[-_.]+", "-", name).lower()
listed = {(norm(c["name"]), c["version"]) for c in bom["components"]}
frozen = {(norm(a), b) for a, b in (l.strip().split("==") for l in open(sys.argv[3]) if l.strip())}
assert listed == frozen, (sorted(listed - frozen), sorted(frozen - listed))
print("SBOM matches:", len(listed), "components and the wheel hash")
PY
rm -f "$F"
```

若 venv 是用 pip 建立的，`uv pip freeze` 那一行請改用 `"$R/venv/bin/pip" freeze`。

## 8. 設定

把原始碼封存檔解到暫存位置，第 9 節要從裡面取 units：

```sh
tar -xzf jt-oz-bridge-src.tar.gz            # creates ./jt-oz-bridge-src/
```

`jt-oz-bridge-src/config.example.toml` 列出每項設定與預設值。以 `root:jtoz` 640 寫出 `/etc/jt-oz-bridge/config.toml`，只放要改的行。

第一次啟動時只需要金鑰參照。其他設定、所有整合（關閉）與資料庫（`/var/lib/jt-oz-bridge` 裡的 `bridge.db`）都用預設值，所以檔案只要這樣；`install.py` 寫的也一樣：

```toml
[security]
secret_key_ref = "file:/etc/jt-oz-bridge/secrets/master.key"
```

密鑰參照的格式為 `env:NAME` 或 `file:/absolute/path`。密鑰檔必須是一般檔案（不可是符號連結）、擁有者為服務帳號、只有擁有者可讀（權限 600），且不超過 64 KiB。未知的設定鍵會被拒絕。可用 `JTOZ__SECTION__FIELD` 環境變數覆寫單一設定。

以服務帳號驗證設定檔（不建立連線、不解析憑證），建立一次加密金鑰，再建立資料庫：

```sh
B="runuser -u jtoz -- $R/venv/bin/jt-oz-bridge --config /etc/jt-oz-bridge/config.toml"
$B validate
$B generate-key --secret-output /etc/jt-oz-bridge/secrets/master.key
$B migrate
```

`generate-key` 不會覆寫既有檔案，也不會印出金鑰。**請現在就另外備份金鑰**（例如存到離線媒體）：沒有它就無法讀取資料庫或備份，而且金鑰不可與備份放在一起。`migrate` 需明確執行，可重複執行；`serve` 會拒絕尚未遷移的資料庫，也拒絕以 root 執行。

## 9. 安裝並啟動服務

安裝主單元，並用 drop-in 指向版本目錄；之後升級只需修改 drop-in：

```sh
SRC=jt-oz-bridge-src/ops/server
install -m 644 "$SRC/jt-oz-bridge.service" /etc/systemd/system/
install -d -m 755 /etc/systemd/system/jt-oz-bridge.service.d
cat > /etc/systemd/system/jt-oz-bridge.service.d/50-release.conf <<EOF
[Service]
ExecStart=
ExecStart=$R/venv/bin/jt-oz-bridge --config /etc/jt-oz-bridge/config.toml serve
EOF
systemctl daemon-reload
systemctl enable --now jt-oz-bridge
```

此單元以 `jtoz` 執行，沒有任何 capability，啟用 `NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome=true`，只能寫入 `/var/lib/jt-oz-bridge`，記憶體上限 1 GiB。單元中提到 `jt-opencode-owner.service` 與停止通知單元（第 12 節）；這些尚未安裝時，systemd 只會記錄一則提示。

## 10. 冒煙檢查

`sudo /opt/jt-oz-bridge/install.py status` 用一個唯讀指令做完下面所有檢查，還會多看幾項：版本與可回滾的版本、服務與 `/readyz`、OpenCode 與 Zulip、已核准的外掛、各專案開了哪些功能、等待中的工作、用白話解釋最近一小時 journal 的代碼，以及剩餘磁碟空間。每個問題後面都附下一步要執行的指令；一切正常時結束碼為 0，需要處理時為 4（給程式用可加 `--json`）。手動檢查：

橋接只保存 Zulip 的 ID。`status`、`settings`，以及安裝工具自己的 `sudo /opt/jt-oz-bridge/install.py topics` 和 `access`（內容與 `jt-oz-bridge topics`、`access` 相同，但不列目錄與位址）會在 ID 旁顯示名稱：用 bot 的金鑰以唯讀方式向設定的 Zulip 伺服器查詢每個人的全名與每個頻道的名稱，絕不查詢 email。別人取的名稱會先去掉控制字元與文字方向字元再顯示。Zulip 幾秒內沒有回應時只列 ID，並附一行說明；加上 `--no-names` 就不查詢。

```sh
systemctl is-active jt-oz-bridge
systemctl show jt-oz-bridge -p NRestarts -p ExecStart
curl -s http://127.0.0.1:8765/healthz     # {"status":"alive"}
curl -s http://127.0.0.1:8765/readyz      # {"ready":true,"mode":"foundation","agent_consumers":false}
journalctl -u jt-oz-bridge --since -5min -p warning --no-pager
```

`foundation` 表示服務、設定、金鑰與資料庫都正常，但還沒有任何整合在執行。資料庫或 runtime 尚未就緒時，`/readyz` 會回 503 與 `"ready":false`。第一個服務持有租約期間，第二個服務實例會被拒絕。

## 11. 連接 Zulip 與 OpenCode

一次處理一個專案，先從拋棄式專案開始。詳細程序見[維運](OPERATIONS_SOP_zh-tw.md)。

### Zulip

1. 在 Zulip 建立 **generic bot**（個人設定 → Bots → 新增 bot），不要給它管理員權限。
2. 建立保護歷史記錄的**私人**頻道。只加入 bot 和可以使用該頻道所屬專案的人；頻道成員都能讀到其中所有話題。
3. 用一個指令連接（安裝程式結束時會問要不要直接做）：

   ```sh
   sudo /opt/jt-oz-bridge/install.py zulip
   ```

   它會詢問 Zulip 網址、bot 的 email 與頻道（預設 `jt-oz-bridge`）；寫腳本時也可用 `--url`、`--bot-email`、`--channel` 直接給。它會詢問 bot 的 API 金鑰（輸入時不顯示），存到 `/etc/jt-oz-bridge/secrets/zulip-api-key`（`jtoz`，600）。它只用 GET 請求確認：這個帳號是沒有管理員權限的 bot，頻道是私人頻道且 bot 在裡面。接著列出頻道裡的人，等已安裝的版本驗證通過後，把他們的使用者 ID 與頻道 ID 寫進 `[[zulip_realms]]`（檔案裡沒有這個表就加上）。原本的檔案會留成 `config.toml.<時間>`。

   - `--plan` 只顯示同樣的內容，不做任何變更。
   - 有多個頻道就重複 `--channel`；頻道成員變動後再執行一次即可。
   - 如果 Bridge 已經連上 OpenCode，它改寫成 `config.toml.new`，再依[維運](OPERATIONS_SOP_zh-tw.md)的步驟切換。

   也可以手動：用 `runuser -u jtoz -- sh -c 'umask 077; cat > /etc/jt-oz-bridge/secrets/zulip-api-key'` 儲存金鑰，再在 `[[zulip_realms]]` 設定 `enabled = true`、`url`、`bot_email`、`api_key_ref = "file:/etc/jt-oz-bridge/secrets/zulip-api-key"`、`allowed_user_ids` 與 `allowed_channel_ids`。ID 可在個人資料與頻道設定中看到。

4. `request_budget` 要低於 Zulip 伺服器對該 bot 的速率限制。

### OpenCode

**新主機還無法用現有工具完成。** 橋接只透過 runtime manifest 連到 OpenCode：裡面是只用 GET 取得的證據，涵蓋確切的 OpenCode 版本、它的行程與資料集，以及第一個對話的規則、模型設定和已完成的回合。`install.py project`（內部執行 `onboard_root.py`）是在已有這份 manifest 的橋接上再加一個專案；目前還沒有任何已發布的工具能寫出第一份，所以在新主機上，下面的步驟還無法完成 OpenCode 連線。橋接本身、升級和 Zulip 連線都不受影響。

1. OpenCode 必須已用自己的帳號執行，並只在 loopback 監聽（例如 `opencode serve --hostname 127.0.0.1 --port 4096`；`ops/server/opencode.service` 是範例單元）。設定橋接的過程中，不要讓任何東西重啟它。
2. 在 `[[opencode_backends]]` 設定 `enabled = true`、`base_url`；若伺服器需要憑證，以 `file:` 參照設定 `credential_ref`。在 `[[projects]]` 描述專案與其工作目錄。
3. 安裝唯讀輔助服務，用來證明哪個 OpenCode 行程、資料集與目錄才是真的。把 `ops/server/owner-probe.py` 與 `directory-probe.py` 複製到 `/opt/jt-oz-bridge/`，安裝 `jt-opencode-owner.socket`／`.service` 與 `jt-opencode-directory.socket`／`.service`，並把兩個服務的 `User=`／`Group=` 改成執行 OpenCode 的帳號。等它們的 JSON 設定存在後（由納管步驟產生）再啟用 socket。
4. 之後的每個專案，在版本的套件包目錄裡用一個指令加入；加上 `--plan` 會先列出每一步：

   ```sh
   sudo ./install.py project <專案 ID> --session <ses_...> --directory <工作目錄> \
       --native-project <OpenCode 專案 ID> --plan
   sudo ./install.py project <專案 ID> --session <ses_...> --directory <工作目錄> \
       --native-project <OpenCode 專案 ID>
   ```

   它執行 `ops/server/onboard_root.py`（`prepare`、`directory`、`probe`、`cleanup`、`seal`），以唯讀請求與受控測試檔證明一個既有 session；接著檢查結果，並在一個短時段內切換（即下面第 5、6 步），任何一步失敗都會放回原本的檔案。過程中不會開啟 OpenCode 的資料庫，也不會重啟 OpenCode。同一次執行加上 `--new-conversations`、`--subagents`、`--compact` 可一併開啟更多功能。作法見[維運：納管專案](OPERATIONS_SOP_zh-tw.md)。
5. 若要手動進行：在橋接停止時，以服務帳號用封存的設定執行 `enroll-runtime`，安裝封存的檔案，再重新啟動：

   ```sh
   systemctl stop jt-oz-bridge
   runuser -u jtoz -- "$R/venv/bin/jt-oz-bridge" --config <sealed config> enroll-runtime
   # install the sealed config.toml and local-observer.json into /etc/jt-oz-bridge/
   systemctl start jt-oz-bridge
   curl -s http://127.0.0.1:8765/readyz      # expect "mode":"managed","agent_consumers":true
   ```

6. 為 `jt-oz-bridge sessions` 與 `doctor` 安裝本機 observer：`jt-oz-observer.service` 加上與第 9 節相同形式的 drop-in `/etc/systemd/system/jt-oz-observer.service.d/50-release.conf`（先寫空的 `ExecStart=`，再寫 `ExecStart=$R/venv/bin/jt-oz-bridge --config /etc/jt-oz-bridge/config.toml observe-serve --policy /etc/jt-oz-bridge/local-observer.json`）。啟用它，並在 `/readyz` 回報就緒之後才啟動。
7. 在 Zulip 的頻道中開新話題，隨便輸入一句話，選擇對話，然後輸入任務。

## 12. 選用單元

**停止與恢復通知。** 把 `ops/server/bridge_notice.py` 複製為 `/opt/jt-oz-bridge/bridge-notice.py`、`bridge_standby.py` 複製為 `/opt/jt-oz-bridge/bridge-standby.py`，安裝 `jt-oz-bridge-notice.service`、`jt-oz-bridge-standby.service`、`jt-oz-bridge-recovered.service` 與 `jt-oz-bridge-recovered.timer`，然後：

```sh
/usr/bin/python3 -I /opt/jt-oz-bridge/bridge-notice.py --dry-run   # prints, sends nothing
systemctl daemon-reload
systemctl enable --now jt-oz-bridge-recovered.timer
```

當橋接失敗且四分鐘內沒有自己恢復時，會在第一個允許的頻道（話題 `Bridge 狀態`）發一則通知，standby 會在每個話題回覆一次；`/readyz` 恢復就緒後，timer 會再發一則「已恢復」通知。這些腳本只用 Python 標準函式庫，並以 root 讀取橋接設定與密鑰。

**版本監看（選用）。** 把 `ops/server/release_watch.py` 複製為 `/opt/jt-oz-bridge/release-watch.py`，安裝 `jt-oz-release-watch.service` 與 `jt-oz-release-watch.timer`，然後：

```sh
/usr/bin/python3 -I /opt/jt-oz-bridge/release-watch.py --dry-run   # prints, sends nothing
systemctl daemon-reload
systemctl enable --now jt-oz-release-watch.timer
```

它每天只用 GET 查一次實際 Zulip 版本、GitHub 上公開的 Zulip 版本清單與 OpenCode 的更新資訊，每個新版本只在 `Bridge 狀態` 發一次，並寫明這一版橋接接不接受。它不安裝任何東西。升級 Zulip 前請執行 `ops/server/check_zulip_upgrade.py`（見維運 SOP）。

**管理主控台。** `runuser -u jtoz -- "$R/venv/bin/jt-oz-bridge" --config /etc/jt-oz-bridge/config.toml bootstrap-admin --username admin` 會印出一次性密碼，第一次登入時必須更改。主控台使用 Secure cookie，因此需要 HTTPS 反向代理與 `admin.public_url`；橋接本身請維持在 loopback。

## 13. 疑難排解

| 症狀 | 檢查 |
|---|---|
| `Configuration/operation rejected` | 以 `jtoz` 執行 `validate`。檢查第 2 節的路徑、擁有者與權限；密鑰檔必須是 600 且擁有者為 `jtoz`。此訊息刻意不顯示輸入值。 |
| 服務立刻結束 | `journalctl -u jt-oz-bridge -n 50`。是否已用這個版本執行 `migrate`？Python 直譯器是否在 `/root` 與 `/home` 之外？ |
| `/readyz` 回 503 | 資料庫、租約或 runtime 尚未就緒，請看 journal。納管後可用 `jt-oz-bridge doctor` 找出缺少的部分。 |
| `pip download` 找不到 wheel | 該相依套件沒有該平台標籤的 wheel；加上正確的 `--platform` 標籤，或在目標平台的機器上建置 wheel。 |
| `--require-hashes` 失敗 | 檔案與鎖定檔不符。不要拿掉這個選項，請從官方套件索引重新取得檔案。 |

下一步：[升級](UPGRADE_zh-tw.md) · [移除](UNINSTALL_zh-tw.md) · [維運](OPERATIONS_SOP_zh-tw.md)
