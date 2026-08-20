# This is my Portfolio project.

# Vuln finder.

### 11 Checks are gona perform on the target website and we are going to check following things:

* DKIM
* DMARK
* Domain Registration
* HTTPS Enforcement (Is https is enabled or not if yes then how many redirect it takes to reach https.. IG you know what I'm talking about)
* Registration Change (Snapshot difference between two checks)
* Security Header
* Security TXT
* SPF
* Tech Fingerprint (using wapplyzer lib.)
* TLS Certificate
* Vuln Advisories (check tech's caught in tech fingerprint and search in NVD and KEV directories for latest CVE for that tech and it's version and also gives the CVE related to previous version of that tech)

### Tech used :

* Celery
* Redis (as task queue)
* Wapplyzer lib.
* NVD (National Vulnerability Database)
* KEV (Known Exploited Vulnerabilities)
* Docker
* Postgres