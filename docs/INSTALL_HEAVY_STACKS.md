# Dark_Hunter-APT — Heavy Stack Setup (OpenVAS · ELK · TheHive · Cortex · Faraday)

These engines are **optional** and **decoupled** — Dark_Hunter-APT talks to them
over their APIs and starts them on demand. The core framework (Nmap, Searchsploit,
Nikto, WhatWeb, Wfuzz, ZAP, Metasploit) runs fine without any of them.

> ⚠️ **Resource note:** running OpenVAS *and* ELK *and* TheHive+Cortex together
> needs real RAM (8 GB+ comfortably). On a small lab box, bring them up one at a
> time, or host them on a separate, larger machine and point `config.yaml` at it.

---

## 1. OpenVAS / Greenbone (GVM) — vulnerability scanning

### Install & provision
```bash
sudo apt update && sudo apt install -y gvm
sudo gvm-setup                 # creates admin user, syncs NVT/SCAP/CERT feeds (slow, first time)
sudo gvm-check-setup           # verify everything is green
sudo gvm-start                 # start the services (gvmd, ospd-openvas, gsad)
```
`gvm-setup` prints the generated **admin password** — save it.

### Wire it into Dark_Hunter-APT
```bash
pip install python-gvm                       # inside the .venv
export DH_GVM_PASS='<the admin password>'
```
```yaml
# config.yaml
tools:
  openvas:
    enabled: true
    gmp_host: "127.0.0.1"
    gmp_port: 9390
    username: "admin"
    password_env: "DH_GVM_PASS"
```
Run with it:
```bash
./dark-hunter scan <target> --phases network,vuln --openvas
```
If GVM is not reachable the module records "OpenVAS scan not performed" and the
run continues (soft-fail). Use a Unix socket instead of TLS by passing
`gvm_socket=/run/gvmd/gvmd.sock` in the module options.

---

## 2. ELK Stack (Elasticsearch + Kibana) — centralized logging

### Quickest: Docker
```bash
# Elasticsearch (single node, security off for a lab ONLY)
docker run -d --name es -p 9200:9200 \
  -e "discovery.type=single-node" -e "xpack.security.enabled=false" \
  -e "ES_JAVA_OPTS=-Xms1g -Xmx1g" \
  docker.elastic.co/elasticsearch/elasticsearch:8.15.0

# Kibana
docker run -d --name kibana -p 5601:5601 \
  -e "ELASTICSEARCH_HOSTS=http://host.docker.internal:9200" \
  docker.elastic.co/kibana/kibana:8.15.0
```

### Wire it in
```yaml
integrations:
  elk:
    enabled: true
    url: "http://127.0.0.1:9200"
    index: "dark-hunter"
    username: ""            # set if security is enabled
    password_env: "DH_ELK_PASS"
```
Findings are bulk-indexed on every run. In Kibana, add a data view on
`dark-hunter*` and build dashboards (see `MONITORING_LOGGING.md`).

---

## 3. TheHive & Cortex — incident management & analysis

TheHive (case/alert management) and Cortex (observable analyzers) are typically
run together with their own Elasticsearch. Use the official Docker Compose from
StrangeBee, then:

### Wire TheHive in
```bash
# In TheHive UI: create an organisation + a user, generate an API key.
export DH_THEHIVE_KEY='<api-key>'
```
```yaml
integrations:
  thehive:
    enabled: true
    url: "http://127.0.0.1:9000"
    api_key_env: "DH_THEHIVE_KEY"
```
Each run raises a TheHive **alert** carrying the findings as observables, with a
severity derived from the worst finding.

### Wire Cortex in
```bash
export DH_CORTEX_KEY='<cortex-api-key>'
```
```yaml
integrations:
  cortex:
    enabled: true
    url: "http://127.0.0.1:9001"
    api_key_env: "DH_CORTEX_KEY"
```
Unique target hosts/IPs are submitted to Cortex for enrichment.

---

## 4. Faraday — collaborative findings management

```bash
sudo apt install -y faraday-server        # present on Kali
faraday-manage initdb                     # first-time DB init (uses local PostgreSQL)
faraday-server &                          # starts on http://127.0.0.1:5985
```
Faraday uses the local **PostgreSQL** and **Redis** (both already present on
this host). Create/confirm a user, then:
```yaml
integrations:
  faraday:
    enabled: true
    url: "http://127.0.0.1:5985"
    username: "faraday"
    password_env: "DH_FARADAY_PASS"
    workspace: "dark_hunter"
```
```bash
export DH_FARADAY_PASS='<password>'
```
On each run, hosts and vulnerabilities are created in the configured workspace.

---

## 5. OWASP ZAP — daemon mode for web scanning

ZAP is used via its REST API. Start it headless before a web scan:
```bash
zaproxy -daemon -port 8090 -config api.disablekey=true     # lab only; use an API key in prod
```
```bash
./dark-hunter scan https://app.example.local --zap          # passive
./dark-hunter scan https://app.example.local --zap --fuzz --aggressive   # + active
```
If the daemon is not reachable, the ZAP step is skipped with a note and the run
continues.

---

## 6. Verifying integrations

```bash
./dark-hunter doctor                 # tools + libraries + config
./dark-hunter scan <target> ...      # the run summary prints an "Integrations" section:
#   Integrations:
#     elk        ok    indexed to 'dark-hunter'
#     faraday    ok    workspace 'dark_hunter'
```
All integrations **soft-fail**: a misconfigured or down service is reported but
never aborts the assessment.
