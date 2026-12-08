# NVD CVE Monitor

Pulls CVEs from the NIST NVD API (v2.0), checks them against rules in `config.yaml` (mainly **CPE 2.3** product names), and posts any new matches to a Microsoft Teams channel as an Adaptive Card.

It can run from the command line or Task Scheduler, or serverless as an [Azure Function](#deploy-as-an-azure-function) on a timer.

## Setup

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
copy config.example.yaml config.yaml   # edit the rules
copy .env.example .env                 # add the secrets
```

- **NVD_API_KEY** (optional): request one at https://nvd.nist.gov/developers/request-an-api-key. With a key the app can make 50 requests per 30 seconds instead of 5.
- **TEAMS_WEBHOOK_URL**: in the Teams channel, open **⋯ → Workflows → "Send webhook alerts to a channel"** and copy the URL it gives you. The older Office 365 incoming-webhook connectors have been retired.

## Filtering by CPE 2.3

NVD records the products each CVE affects as CPE 2.3 names:

```
cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
cpe:2.3:o:fortinet:fortios:7.2.8:*:*:*:*:*:*:*
```

`part` is `a` (application), `o` (operating system) or `h` (hardware). `*` means any value, `-` means not applicable, and `*` or `?` inside a value act as wildcards. Fields left off the end count as `*`.

| In `cpes:` | Matches |
|---|---|
| `cpe:2.3:o:fortinet:fortios:7.2.8:*:*:*:*:*:*:*` | CVEs affecting FortiOS 7.2.8, including through NVD's version ranges (e.g. `7.2.0 <= v < 7.2.9`) |
| `cpe:2.3:a:apache:http_server:2.4.*` | any 2.4.x release |
| `cpe:2.3:o:paloaltonetworks:pan-os` | every version |
| `microsoft:exchange_server` / `microsoft` | shorthand for every version of a product, or every product from a vendor |

To find the exact name NVD uses for a product, search NVD's CPE dictionary:

```powershell
.venv\Scripts\python -m nvd_monitor --find-cpe "fortinet fortios 7.2.8"
```

Each alert shows which affected entry matched, e.g. `apache:http_server 2.4.0 <= v < 2.4.50`.

A CVE triggers an alert if it matches **any** rule. Within a rule, **every** criterion you set must match. You can combine `cpes` with `min_cvss`, `severities`, `keywords` and `kev_only`; see `config.example.yaml`.

Things to know:
- NVD usually adds CPE data a few days after a CVE is published. With `date_field: lastMod` (the default), CVEs are checked again whenever they are updated, so a new CVE alerts once NVD has added its CPE data. To catch CVEs before that, add a `keywords` rule as well.
- Version comparison is best-effort for unusual vendor version schemes. A version with a wildcard (like `2.4.*`) counts as a match for any overlapping range.

## Run locally

```powershell
.venv\Scripts\python -m nvd_monitor --dry-run --since 7d   # print matches only; posts nothing, saves no state
.venv\Scripts\python -m nvd_monitor                        # normal run
```

Each run checks the period since the previous run, minus a 15-minute overlap. On the first run it checks the last 24 hours. A CVE that has already been alerted is not sent again for `dedupe_days` days. That record is kept in `state.json`. If posting to Teams fails, the last-run time is not advanced, so the next run tries again.

To run it hourly with Windows Task Scheduler:

```powershell
schtasks /Create /SC HOURLY /TN "NVD CVE Monitor" /TR "cmd /c cd /d C:\driverlane\projects\nistapimonitor && .venv\Scripts\python -m nvd_monitor >> monitor.log 2>&1"
```

## Deploy as an Azure Function

`function_app.py` is a timer-triggered function (Python v2 programming model) that does one normal run at the top of every hour, UTC. A function's local disk doesn't persist between runs, so on Azure the state is kept in Blob Storage. Setting `STATE_BLOB_CONTAINER` switches this on; the app then uses the function app's own storage account (`AzureWebJobsStorage`).

### Prerequisites

- An Azure subscription, the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) (`az login`), and [Azure Functions Core Tools v4](https://learn.microsoft.com/azure/azure-functions/functions-run-local) (`func`).
- A finished `config.yaml` in the project folder. It is deployed with the code. `.gitignore` excludes it from git, but `.funcignore` doesn't exclude it from deployment.

### 1. Create the Azure resources (Flex Consumption plan)

```powershell
$RG = "rg-nvd-monitor"
$LOC = "eastus"
$SA = "stnvdmonitor$(Get-Random -Maximum 99999)"   # storage names: 3-24 lowercase letters/digits, globally unique
$APP = "func-nvd-monitor-$(Get-Random -Maximum 99999)"

az group create -n $RG -l $LOC
az storage account create -n $SA -g $RG -l $LOC --sku Standard_LRS --allow-blob-public-access false
az functionapp create -g $RG -n $APP --storage-account $SA `
  --flexconsumption-location $LOC --runtime python --runtime-version 3.11
```

This also creates Application Insights for logs.

### 2. Configure settings and secrets

```powershell
az functionapp config appsettings set -g $RG -n $APP --settings `
  STATE_BLOB_CONTAINER=nvd-monitor `
  "NVD_API_KEY=<your NVD key>" `
  "TEAMS_WEBHOOK_URL=<your Teams workflow URL>"
```

- The webhook URL acts as a password: anyone who has it can post to the channel. For production, put it and the NVD key in **Azure Key Vault**. Set each setting to a Key Vault reference such as `@Microsoft.KeyVault(SecretUri=https://<vault>.vault.azure.net/secrets/teams-webhook/)`, and give the function app's managed identity *Key Vault Secrets User* on the vault.
- If your function app connects to its storage with a managed identity instead of a connection string (no `AzureWebJobsStorage` setting), also set `STATE_BLOB_CONNECTION` to a storage connection string.

### 3. Deploy

```powershell
func azure functionapp publish $APP
```

Azure builds remotely and installs `requirements.txt`. To change the rules later, edit `config.yaml` and publish again.

### 4. Test and monitor

To trigger a run now instead of waiting for the hour:

```powershell
$HOST_NAME = az functionapp show -g $RG -n $APP --query defaultHostName -o tsv
$KEY = az functionapp keys list -g $RG -n $APP --query masterKey -o tsv   # admin key: keep private
Invoke-RestMethod -Method Post -Uri "https://$HOST_NAME/admin/functions/nvd_monitor" `
  -Headers @{ "x-functions-key" = $KEY } -ContentType "application/json" -Body '{"input":""}'
```

To see the output, open Application Insights for the app in the Azure portal and use **Logs** (`traces` table) or **Live metrics**. A failed run (NVD or Teams unreachable) marks the invocation as failed. You can set an Application Insights alert on failures.

### Change the schedule

Edit the `schedule` in `function_app.py`. It uses NCRONTAB (`sec min hour day month weekday`) in UTC. For example, `0 */15 * * * *` runs every 15 minutes and `0 0 7 * * 1-5` runs at 07:00 on weekdays. Each run covers the time since the last successful one, so nothing is missed between runs.

### Run the function locally (optional)

```powershell
copy local.settings.example.json local.settings.json   # add your secrets
npx azurite                                            # local storage emulator, in a second terminal
func start
```

## Tests

```powershell
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```
