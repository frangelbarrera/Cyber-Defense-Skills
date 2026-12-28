# Andromeda: investigación de fuentes de inteligencia

**Research cut-off:** 2026-11-14. **Consolidation:** 2026-11-16. **Status:** 106 research profiles completed (a0–a105); duplicate records are consolidated by upstream source. The catalog grows from 55 to 104 records. No source is declared as an implemented connector. The catalog's existing `phase_1` and `planned` states are planning labels, not evidence of an operational connector; this research effort implemented no connectors. This research verifies primary documentation; it does not itself authorize copying or redistributing datasets.

## Qué se investigó en este corte

The 106 profiles cover global vulnerability sources, taxonomies and prioritization; package and distribution advisories; operating systems; OT manufacturers; networking and telecommunications; IoT and consumer electronics; drones, robotics, firmware and chipsets; and research/exploitation references. Each profile records evidence, endpoints, formats, download/synchronization, cadence, history, limits, identifiers/products, and licensing disposition. Some profiles research the same origin from different scopes and are consolidated into a single source record without losing complementary evidence.

**Inventario por dominio:** Vulnerabilidades globales y taxonomías (CVE, NVD/CPE, EUVD, CWE, KEV, EPSS, SSVC, CERT/CC, VulnCheck); software libre/paquetes y sistemas operativos (OSV, GitHub Advisories, PyPI, npm, Maven/Sonatype, Go, RustSec, RubySec, Packagist, NuGet, Linux, Debian, Ubuntu, Red Hat, SUSE, Alpine, Microsoft, Apple, Android, ChromeOS, FreeBSD, RTOS); OT industrial (Siemens, Rockwell, Schneider, ABB, Honeywell, Emerson, Yokogawa, Mitsubishi, Omron, Beckhoff, WAGO, Phoenix Contact, Bosch Rexroth, B&R, CODESYS, Moxa, Advantech, Hitachi Energy, GE Vernova y CISA ICS); redes/telecom (Cisco, Juniper, Fortinet, Palo Alto, Check Point, Huawei, Nokia, Ericsson, MikroTik, Ubiquiti, TP-Link, NETGEAR, HPE Aruba, F5, Cloudflare, 3GPP); IoT/electrónica (Axis, Hikvision, Dahua, Hanwha Vision, Bosch, Synology, QNAP, Ring, Nest, SmartThings, LG, Samsung TV, Sony, Xiaomi, TP-Link Kasa/Tapo); y drones/robótica/embebidos (DJI, Parrot, Autel, PX4, ArduPilot, Betaflight, INAV, ROS 2, Qualcomm, MediaTek, NXP, Broadcom, Espressif, Nordic), además de Exploit-DB, Metasploit, Nuclei, Packet Storm, GitHub público y CERT/CC.

Most sources remain in `research_required` or are only partially researched. `UNKNOWN` means a capability has not been verified; it does not mean the capability does not exist. Finding feeds/APIs or accessing public HTML does not establish permission to store or redistribute content. No bulk collections were downloaded, and no exploits, PoCs, or templates were executed.

## Fichas terminadas

### 1. CVE Program / CVE List V5

**Fuente / editor:** CVE Program; content is published by CVE Program partners; repository maintained under CVEProject. **Dominio:** vulnerability intelligence. **Prioridad sugerida por la ficha:** high. **Confianza:** high for repository, documented downloads, formats and cadence; low/review required for legal reuse terms and hosting limits

**URL canónica:** https://github.com/CVEProject/cvelistV5 [1] [2] [3] [4] [5] [6] [7]

**Acceso y formatos verificados:** CVE Record Format JSON (version carried by each record; current schema production release is 5.2 per repository notes/API docs); Public unauthenticated Git clone/pull and downloadable ZIP release assets are documented; data is also browser-searchable/downloadable from repository; Legacy CSV, HTML, XML, CVRF downloads unsupported since 2024-06-30; No pagination applies to Git/release archive access; do not infer/use a separate API or scraping mechanism [1] [2] [3] [4]

**Endpoints comprobados:** https://github.com/CVEProject/cvelistV5 (canonical public repository; git clone/pull documented); https://github.com/CVEProject/cvelistV5/releases (release assets; full daily baseline and hourly delta ZIPs); https://cveawg.mitre.org/api-docs/ (CVE Services API documentation, not identified as bulk public download endpoint); https://api.github.com/repos/CVEProject/cvelistV5 (public GitHub repository metadata; no content license declared in metadata) [1] [2] [3] [4] [5]

**Descarga completa:** Yes: daily full baseline release asset named YYYY-MM-DD_all_CVEs_at_midnight.zip; repository README says each release contains current records and ZIP assets are large. Git clone provides the repository dataset. Specific current asset URL varies by release and must be resolved from its release page; no single static full ZIP URL documented.

**Incremental / cadencia / historial:** Documented options: git clone then git pull; or hourly release ZIPs named YYYY-MM-DD_delta_CVEs_at_Hour00Z.zip, explicitly delta only since baseline. deltaLog.json retains rolling ~30 days normally; complete prior deltaLog history can be viewed in Git history. Do not infer semantics beyond docs. Cadencia: Repository content updated through official CVE Services API about every 7 minutes; release artifacts include midnight UTC daily full baseline and hourly UTC deltas. This is documented cadence, not availability SLA. Historial: Git history provides repository revisions and full historical deltaLog.json history; release pages contain descriptions of CVEs added/updated since prior release. Record-level modified/published/reserved dates are available in schema, but README documents historic date corrections and known discrepancies (including approx. 515 MITRE CNA-LR records May 8–June 7 2024). No promise of immutable record history; retain local snapshots/commits if audit history required.

**Límites y autenticación:** Repository and releases publicly accessible without credentials per documented download path. No pagination for Git/release file download; exact hosting throttles/size limits UNKNOWN. ZIP files described as very large. CVE Services API is distinct: most endpoints require credentials; it is not needed for the documented bulk repository downloads. No public API rate-limit/pagination claims verified; REVIEW_REQUIRED.

**Identidad de producto y versiones:** Primary key CVE ID (e.g., CVE-YYYY-NNNN); record schema carries CVE record metadata, descriptions, references, provider containers and affected product/version data. Product identity/version support includes CPE and PURL-capable fields (PURL support added in format 5.2); records can use CNA, CVE Program and optional ADP containers. Completeness/normalization of product/version fields varies by record/provider; not a complete software inventory.

**Licencia y redistribución:** Conservative: content is governed by CVE Program Terms of Use, separate from software/client licenses. Official README links terms, but the terms page extraction only yielded title and exact current license text/permission conditions could not be verified here; repository GitHub metadata reports license=null. Treat content license as UNKNOWN / REVIEW_REQUIRED; do not assume CC0, public domain, or an open-source license. Client software license is not a grant for CVE content. Controles: Official site says content may be searched, downloaded and used per CVE Program Terms of Use. Exact attribution wording, commercial-use permission, downstream republication/redistribution conditions and any required notices are REVIEW_REQUIRED because terms text was not readable/verified. Require legal review before republishing or commercial redistribution; preserve record provenance and source links as prudent controls, not a verified license requirement.

**Valor y límites:** High-value, global identifier/catalog of vulnerabilities publicly identified by or reported to the CVE Program; record quality and enrichment vary among CNAs/ADPs. This fiche covers only official CVE List V5 repository/download distribution—not NVD, CVE Services write/automation API, KEV as a standalone source, or third-party mirrors. Must parse multiple containers; duplicate references may occur. Metrics can be affected by documented historical date corrections/discrepancies. No exploit code/PoCs accessed.

### 2. NVD API 2.0 / CPE (vulnerabilidades globales)

**Source / publisher:** National Vulnerability Database (NVD), National Institute of Standards and Technology (NIST), U.S. Department of Commerce. **Domain:** Cybersecurity; vulnerabilities and product catalog. **Priority suggested by this profile:** high. **Confidence:** high for endpoints, parameters, pagination, usage limits, published cadence, and NIST's notice/position on CPE; medium for rights in the global CVE dataset because of third-party contributions; REVIEW_REQUIRED for field-level legal scope and the current direct XML format.

**URL canónica:** https://nvd.nist.gov/ [8] [9] [10] [11] [12] [13] [14]

**Verified access and formats:** REST API over HTTP GET, with UTF-8 JSON responses; public API, no authentication required; optional API key in the `apiKey` header increases the rate limit. Downloadable JSON 2.0 feeds are compressed as ZIP/GZ and include META files with size and SHA-256 metadata. The legacy CPE XML dictionary is mentioned on the CPE page, but the feeds page lists the CPE Dictionary and CPE Match feeds with JSON 2.0 schemas; current direct XML format: REVIEW_REQUIRED. [8] [9] [10] [11]

**Endpoints comprobados:** GET https://services.nvd.nist.gov/rest/json/cves/2.0 — CVE/vulnerabilidades; GET https://services.nvd.nist.gov/rest/json/cpes/2.0 — CPE Dictionary; GET https://services.nvd.nist.gov/rest/json/cpematch/2.0 — criterios de coincidencia CPE (componente adyacente, no confundir con CPE Dictionary); Descargas feed: https://nvd.nist.gov/vuln/data-feeds; JSON 2.0 en https://nvd.nist.gov/feeds/json/cve/2.0/ (feeds CVE), /feeds/json/cpe/2.0/ (CPE) y /feeds/json/cpematch/2.0/ (match); verificar enlaces/filename actuales en página oficial antes de automatizar [8] [9] [10] [11] [12]

**Full download:** Yes: paginate the API from `startIndex=0` through `totalResults`, or import the complete JSON 2.0 feeds. Complete yearly CVE feeds and full CPE Dictionary/Match feeds are listed on the feeds page with META/GZ/ZIP links; yearly CVE feeds are updated once per day. Completeness requires implementing pagination or downloading/importing all relevant feeds, validating META/SHA-256, and treating the scopes separately: CVE, CPE Dictionary, and CPE Match.

**Incremental updates / cadence / history:** For the API, filter `lastModStartDate` and `lastModEndDate` from the last checkpoint and query all paginated results; NVD recommends synchronizing no more often than once every two hours. CPE also exposes a modification filter covering creation, modification, and deprecation. Alternatively, use the rolling eight-day recent/modified CVE feeds, approximately every two hours, checking META before download. Do not assume CPE changes are reflected as CVE modifications. **Cadence:** API data is updated at the frequency of the NVD site; no fixed interval is guaranteed. JSON 2.0 feeds: yearly CVE feeds once per day; recent/modified CVE feeds approximately every two hours; CPE Dictionary and CPE Match are listed as META-backed feeds updated as changes occur (their independent exact frequency is REVIEW_REQUIRED). The CPE page states that updates occur overnight when modifications/new names exist. **History:** CVE records include `published` and `lastModified`; changes may result from publication, analysis/status updates, or CNA-source changes. API Change History exists as a separate resource/documentation; its retention and historical completeness are REVIEW_REQUIRED. CPE returns the `cpeNameId` UUID, `created`/`lastModified`, a `deprecated` flag, and optional `deprecatedBy`; CPE Match returns the `matchCriteriaId` UUID and metadata/version ranges. Do not infer that the API provides complete historical snapshots.

**Límites y autenticación:** Todas las APIs usan GET. Sin clave: 5 solicitudes por ventana móvil de 30 s; con apiKey: 50/30 s. Clave opcional solicitada mediante formulario y enviada en header apiKey. Paginación offset startIndex (base cero), resultsPerPage y totalResults; CVE máximo/default documentado 2.000 por respuesta; CPE máximo/default documentado 10.000. Fechas lastMod requieren ambos extremos, ISO-8601; NVD recomienda espera de 6 s entre solicitudes y sincronización no más de cada 2 h. Límites de tamaño/timeout global: REVIEW_REQUIRED.

**Product and version identity:** A CVE-ID identifies a vulnerability. CVE records may include descriptions, references, CVSS metrics, CWE, and configurations/applicability; content/enrichment may vary and depend on CNAs. CPE 2.3: a 13-component name separated by colons, with the `cpe:2.3` prefix and 11 components describing part, vendor, product, version, and other attributes; the CPE Name UUID is `cpeNameId`. Match criteria use a `matchCriteriaId` UUID and inclusive/exclusive version ranges; they do not necessarily correspond to a single CPE. Product/version fields are declarative matching metadata, not proof of installation or exploitation.

**License and redistribution:** Conservative stance: CPE data hosted/maintained by NIST is declared usable by volunteer non-governmental organizations and not subject to U.S. copyright; NVD states that NIST publications are public domain. However, CVE content may include descriptions/references from CNAs and other third parties; rights by field, jurisdictions outside the U.S., and licenses of incorporated sources are REVIEW_REQUIRED. Do not assign one uniform open license to all components. Client/API software is not included or licensed by this record. **Controls:** NIST requests a visible notice: “This product uses data from the NVD API but is not endorsed or certified by the NVD.” The NVD name may be used to identify the source, not to imply sponsorship/endorsement. NIST appreciates attribution. Before redistributing, commercializing, or publishing a complete CVE corpus or third-party fields, review applicable terms and CNA content provenance/license; uniform reuse permission remains REVIEW_REQUIRED. This does not imply rights to client software, trademarks, linked content, or third-party material.

**Value and limitations:** A broad primary source for vulnerabilities and product/version names, with separate but related CVE, CPE, and CPE Match interfaces. This profile covers only those components, not translation/comment feeds or CCE. Data may be incomplete, modified, rejected, or deprecated; CPE match ranges express applicability and require interpretation. It does not contain or authorize downloading PoCs/exploits; limit consumption to metadata. Do not infer undocumented endpoints or scraping.

### 3. ENISA European Vulnerability Database (EUVD)

**Source / publisher:** European Union Agency for Cybersecurity (ENISA). **Domain:** cybersecurity vulnerability intelligence. **Priority suggested by this profile:** high. **Confidence:** high for endpoints, limits, cadence of the two dumps, scope, and sources; low for content licensing, history, undocumented limits, and full export (marked UNKNOWN/REVIEW_REQUIRED). Reviewed 2026-11-14.

**URL canónica:** https://euvd.enisa.europa.eu/ [15] [16] [17] [18] [19]

**Acceso y formatos verificados:** API REST GET; documentación oficial afirma sin autenticación, headers custom ni request body.; Dump CSV euvd_id,cve_id; solo registros enlazados a CVE publicados.; Dump JSON KEV con cveId, euvdId, dateAdded, sources.; Otros endpoints devuelven JSON (según documentación API); schema detallado completo: UNKNOWN. [15] [16] [17] [18]

**Endpoints comprobados:** GET https://euvdservices.enisa.europa.eu/api/lastvulnerabilities (máximo 8 registros); GET https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities (máximo 8); GET https://euvdservices.enisa.europa.eu/api/criticalvulnerabilities (máximo 8); GET https://euvdservices.enisa.europa.eu/api/search (paginación page desde 0, size default 10, máximo 100; filtros documentados); GET https://euvdservices.enisa.europa.eu/api/enisaid?id={id}; GET https://euvdservices.enisa.europa.eu/api/advisory?id={id}; GET https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping (CSV integral de mapeo CVE-EUVD); GET https://euvdservices.enisa.europa.eu/api/kev/dump (JSON integral KEV consolidado) [15] [16] [17] [18] [19]

**Full download:** Partially verified: a complete dump is available only for the CVE-EUVD mapping and consolidated KEV; no complete dump of all EUVD records is documented. Do not assume an alternative endpoint.

**Incremental updates / cadence / history:** Search supports `fromUpdatedDate`/`toUpdatedDate` and `page`/`size`; these are filters/pagination, not a delta token or a guarantee that all changes are captured. The KEV dump and mapping are updated daily at 07:00 UTC. A reliable delta strategy for all records is UNKNOWN. **Cadence:** Only the CVE-EUVD and KEV dumps are documented as daily at 07:00 UTC in the API documentation. Cadence for the complete records/API is UNKNOWN; the portal shows recent changes, but that does not establish an SLA. **History:** The search endpoint filters by update dates; prior versions of each record or a revision log are UNKNOWN. No historical snapshot is documented.

**Limits and authentication:** Public API, GET without authentication, custom headers, or a request body. `/search`: maximum 100 per request, page starts at 0, default size 10; `last`/`exploited`/`critical` views have a maximum of 8. Other limits/rate limits, availability, and error/retry behavior: UNKNOWN.

**Product and version identity:** EUVD-ID (e.g. EUVD-2025-4893), CVE, and aliases; lookup endpoint by EUVD-ID. Includes products/vendors and affected-version data according to ENISA; search parameters include product/vendor, assigner, CVSS score, EPSS, dates, exploited, and text. Version conventions and completeness: UNKNOWN.

**License and redistribution:** REVIEW_REQUIRED for feed/dump CONTENT. ENISA's general legal notice authorizes reproduction of ENISA material with source acknowledgement unless specific restrictions apply, but EUVD aggregates third-party material (CVE, vendors, CISA, and other sources), and a specific license/redistribution terms for that data were not verified. Conservative license stance: do not redistribute, publish, or commercialize content until legal review and confirmation of rights/conditions by component. Client/API software is separate from content; UNKNOWN, and a software license must not be attributed to data. **Controls:** Recommended attribution: ENISA, European Vulnerability Database (EUVD), URL, and retrieval date; identify and retain attribution/licenses for each third-party source and mark modifications. ENISA's general authorization requires acknowledgement, but does not prove rights to third-party content or resolve commercial use; REVIEW_REQUIRED before redistribution, dump publication, or commercial use.

**Value and limitations:** Official ENISA source aggregating, storing, and enriching publicly available global known vulnerabilities, with exploitation status, criticality, products/versions, mitigations, and advisories. The components are not interchangeable: general EUVD, consolidated EU KEV/CISA KEV, CVE-EUVD mapping, and views/dashboards. The API limits results; only two full dumps are documented. Do not execute/download PoCs; exploitation is recorded as metadata only.

### 4. Common Weakness Enumeration (CWE)

**Fuente / editor:** The MITRE Corporation (CWE Program). **Dominio:** cwe.mitre.org. **Prioridad sugerida por la ficha:** high. **Confianza:** high para los endpoints REST y licencia; medium para completitud bulk y límites, que no se detallan en documentación consultada.

**URL canónica:** https://cwe.mitre.org/ [20] [21] [22] [23] [24] [25] [26] [27] [28]

**Verified access and formats:** Downloads: `Booklet.html`, `CSV.zip`, and `XML.zip` by entry/view; XML is documented as containing the required related content and references. The official REST API returns a JSON representation of XML content for weakness/category/view; access requires no registration or credentials. Exact OpenAPI/Swagger endpoint: REVIEW_REQUIRED; the Quick Start says to download `openapi.json`, but the exact link could not be verified from that guide. [20] [21] [22] [23]

**Endpoints comprobados:** https://cwe-api.mitre.org/api/v1/cwe/version — versión y fecha actual; verificado: versión 4.21, ContentDate 2026-10-28, 984 weaknesses/431 categories/62 views.; https://cwe-api.mitre.org/api/v1/cwe/weakness/79 — API de detalle por identificador, ejemplo oficial.; https://cwe-api.mitre.org/api/v1/cwe/74,79 — recuperación múltiple, ejemplo oficial.; https://cwe-api.mitre.org/api/v1/cwe/74/parents?view=1000 — relación jerárquica, ejemplo oficial.; https://cwe-api.mitre.org/api/v1/cwe/74/children?view=1000 ; https://cwe-api.mitre.org/api/v1/cwe/74/descendants?view=1000 ; https://cwe-api.mitre.org/api/v1/cwe/74/ancestors?view=1000 — ejemplos documentados.; https://cwe-api.mitre.org/api/v1/cwe/category/189 ; https://cwe-api.mitre.org/api/v1/cwe/view/1425 — ejemplos oficiales.; https://cwe.mitre.org/data/downloads.html — página oficial de descargas por vistas. [20] [21] [22] [23] [24]

**Full download:** The official page describes XML/CSV artifacts for views, but the exact URL of a complete release package was not verified; REVIEW_REQUIRED. The API allows content queries and MITRE recommends populating a local cache; do not claim that a specific endpoint is a complete bulk export.

**Incremental updates / cadence / history:** No delta feed, pagination method, or incremental cursor is documented. The API version endpoint can identify the version/date; the guide recommends maintaining a local cache and refreshing after each release. The version archive includes release-to-release diff reports; automated integration/delta handling is REVIEW_REQUIRED. **Cadence:** The official guide says content changes several times per year when a new release is issued; no fixed schedule has been verified. The official news page records CWE 5.0 as published on 2026-10-28. **History:** The official archive at https://cwe.mitre.org/data/archive.html retains previous versions of core downloads, schemas, schema documentation, and diff reports. Changes between releases are available as diff reports. The list is live; per-entry histories include versions/revisions, but overall granularity/retention is REVIEW_REQUIRED.

**Limits and authentication:** The API requires no registration or credentials, according to the official guide. The Quick Start documents no rate limits, quotas, maximum size, or pagination policy: UNKNOWN. Relationship examples use a `view` parameter. A relationship with no results returns `[]` with HTTP 200; a nonexistent ID or incorrect type returns 404. Authentication is not required.

**Product and version identity:** Stable identifiers use the `CWE-N` form (e.g. CWE-79); the API separates weakness/category/view. The product is a community list of software and hardware weaknesses, not a vulnerability or exploit catalog. The version endpoint confirmed 4.21 at the time of review; `ContentDate` was 2026-10-28. Official news announced CWE 5.0 and Schema 8.0 on 2026-10-28. Differences between page/index and API versions are reported; do not assume they are synchronized. Verify the version endpoint during ingestion. Schema 8.0 contains breaking structural changes; migration requires review.

**License and redistribution:** Official terms grant a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Copies for those purposes must reproduce the MITRE copyright designation and license. CWE is a registered trademark of MITRE. Do not conflate the content with client-software licensing; treat artifacts/representations as content subject to these terms. Conservative stance: retain notices and terms text, and consult legal counsel before bulk redistribution, derivatives, or publication if the intended use exceeds the clearly authorized scope. **Controls:** The terms authorize copies for research, development, and commercial use with reproduction of copyright and license; they do not establish a general redistribution prohibition within that scope. Attribute The MITRE Corporation, preserve terms in copies, and do not imply endorsement. For publication/derivatives sublicensed under other schemes, confirm legal scope and preserve notices. No warranties; the content/site is provided “as is.” Do not assume that the client repository license covers CWE content.

**Value and limitations:** A structured, curated corpus of software/hardware weakness types, hierarchies, categories/views, and references, useful for taxonomy and root-cause mapping. The source covers several components/views; this profile covers only CWE List/API and core downloads, not CAPEC, CVE, NVD, or Top 25 rankings as independent sources. The API does not promise deltas; schema changes may break consumers. Do not collect exploitation references as payloads/PoCs.

### 5. CISA Known Exploited Vulnerabilities (KEV) Catalog

**Fuente / editor:** Cybersecurity and Infrastructure Security Agency (CISA), U.S. Department of Homeland Security. **Dominio:** vulnerability intelligence / known exploitation. **Prioridad sugerida por la ficha:** high. **Confianza:** high for official endpoints, formats, fields, and CC0 scope; medium for operational cadence (documented by official-data GitHub mirror); UNKNOWN for undocumented quotas/rate limits and any API/delta guarantee

**URL canónica:** https://www.cisa.gov/known-exploited-vulnerabilities-catalog [29] [30] [31] [32] [33] [34] [35] [36]

**Acceso y formatos verificados:** JSON feed, publicly accessible over HTTPS; whole catalog; CSV file, publicly accessible over HTTPS; whole catalog; HTML catalog and print view; web presentation, HTML catalog paginated (20 results per page as observed/documented on catalog page); No authentication documented or required for these public files; no API contract beyond static download documented [29] [30] [31] [32]

**Endpoints comprobados:** https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json; https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv; https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print; https://www.cisa.gov/sites/default/files/licenses/kev/license.txt; https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json [29] [30] [31] [32] [33]

**Descarga completa:** Verified direct JSON and CSV URLs return full catalog files; JSON contains catalogVersion, dateReleased, count, vulnerabilities. CISA's page links both formats. Full-download workflow is simply retrieval of the respective file URL. No code or PoC fetched/executed.

**Incremental / cadencia / historial:** No official CISA delta endpoint or pagination contract for the data files verified; treat JSON/CSV as full snapshots and compare versions/content locally. Official GitHub mirror is updated shortly after canonical CISA updates and provides public commit history/dashboard as supplemental revision discovery, not a separate CISA delta API. Cadencia: CISA KEV GitHub mirror documentation says updates occur whenever KEV is updated, typically weekdays during normal U.S. Eastern business hours when new/updated entries exist; CISA and mirror expected to synchronize within minutes. Schema updates infrequently (perhaps a few times per year). No guaranteed SLA/fixed schedule verified. Historial: CISA catalog files do not provide an easily accessible inline file revision log per official mirror README. GitHub mirror has Git commit history and interactive change dashboard https://cisagov.github.io/kev-data/; useful for historical comparisons, but it is a mirror and not the canonical publisher. Catalog JSON exposes catalogVersion/dateReleased for current snapshot.

**Límites y autenticación:** No rate limit, API pagination, authentication requirement, or request quota documented for static JSON/CSV downloads: UNKNOWN. Files are whole-catalog snapshots; HTML browsing is paginated (20 shown per page). Do not infer a general API or scrape the HTML as an API.

**Identidad de producto y versiones:** Records use CVE IDs (cveID); include vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, notes, cwes; JSON also has forensicTriage in current schema/data. Products are text labels, not normalized identities. Affected software version ranges are not a dedicated field and are not comprehensively supplied: UNKNOWN/absent; consult linked vendor advisories separately. Notes may contain third-party URLs and prose.

**Licencia y redistribución:** The CISA KEV license file explicitly distributes the KEV database under CC0 1.0; lawful reuse, modification, redistribution and commercial use of the licensed data are permitted. CC0 is for KEV database content, not CISA/DHS trademarks/seals or third-party linked material. Conservative ingestion license: CC0 for structured KEV data only; exclude/carefully review linked external text/assets and do not imply endorsement. Controles: CC0 supports redistribution, including commercial use, of KEV database data. Attribution is not a CC0 condition, but retain source/provenance and license reference as a good practice. Do not use CISA logo/DHS seal or imply endorsement. Third-party links/content remain subject to their own terms/licenses; review before republishing. Software client licensing is independent and not specified by this source.

**Valor y límites:** High-value authoritative CISA list of vulnerabilities known to be exploited in the wild, suitable as a prioritization signal. Single source record covers JSON/CSV/HTML and mirror as distinct access/history components. Not a complete vulnerability database, exploit feed, severity/risk score, or version-range inventory; catalog inclusion is not evidence of PoC availability. Metadata only; do not retrieve exploit code/PoCs.

### 6. FIRST Exploit Prediction Scoring System (EPSS)

**Fuente / editor:** EPSS Special Interest Group at FIRST; scores generated by Empirical Security. **Dominio:** Vulnerability exploitation likelihood signals. **Prioridad sugerida por la ficha:** high. **Confianza:** high for documented access, fields, cadence and stated terms; medium for archive/attribution; low/UNKNOWN for dataset-specific license, rate caps, precise delivery timing and redistribution beyond stated terms

**URL canónica:** https://www.first.org/epss/ [37] [38] [39] [40] [41] [42] [43] [44]

**Acceso y formatos verificados:** API returns structured response; response format reference: https://api.first.org/epss (no auth/registration documented); Gzip-compressed CSV; fields cve, epss, percentile; daily full file; free, no registration; Historical CSV files use same three-field format; later model-era files may have a leading # comment with model version and publish date [37] [38] [39] [40]

**Endpoints comprobados:** https://api.first.org/data/v1/epss (lookup API); https://epss.empiricalsecurity.com/epss_scores-current.csv.gz (redirects; current complete gzip CSV; follow redirects); https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz (documented historical daily CSV pattern); https://github.com/empiricalsec/epss_scores (daily archive; publisher-linked from official data page) [37] [38] [39] [40] [41]

**Descarga completa:** Verified official documentation names stable current complete CSV URL https://epss.empiricalsecurity.com/epss_scores-current.csv.gz and date-pattern full-file URL. URL redirects; follow redirects. Data page directs bulk use to CSV/archive, not API. Exact byte size/checksum/retention guarantee UNKNOWN.

**Incremental / cadencia / historial:** No documented delta/change-feed endpoint found. Daily complete CSV is recommended for bulk refresh; GitHub archive offers dated snapshots. Do not infer delta support. Cadencia: Published daily; exact publication time/time zone or SLA UNKNOWN. Historial: Historical daily scores documented back to 2021-04-14. Model boundaries documented: EPSS v1 2021-04-14; v2 (v2022.01.01) 2022-02-04; v3 (v2023.03.01) 2023-03-07; v4 (v2025.03.14) 2025-03-17; v5 (v2026.06.15) 2026-06-15. Changes across model boundaries can represent methodology shifts. API documents past-date lookup and single-CVE 30-day time series.

**Límites y autenticación:** Public API designed for one CVE/small batches, not bulk synchronization; docs show comma-separated CVEs, date, scope=time-series, score/percentile filters, ordering, offset and limit global parameters. Example default first 100; exact maximum page/row limits and rate limits UNKNOWN. No registration/auth documented. Full CSV is recommended for population-wide access.

**Identidad de producto y versiones:** One record per CVE; fields cve, epss (0–1 probability), percentile (relative rank). Forecast horizon is next 30 days. Dataset/model revisions v1–v5 as listed under history. Not product/version inventory or proof of exploitation; metadata signal only.

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED before commercial redistribution or republishing. FIRST Terms (effective September 2023) grant limited license to distribute retrieved Content only insofar as applicable law permits and only for vulnerability disclosure, cybersecurity incident response, or preventative cybersecurity uses, with proprietary notices retained; other purposes require prior written permission unless copyright/IP policy allows. Terms address Services Content generally, not an explicit EPSS-specific data license. Software-client license is separate and UNKNOWN/not assessed. Controles: Attribution is requested for EPSS use in publications/products. Preserve copyright/trademark/proprietary notices. FIRST Terms restrict distribution/use to stated cybersecurity purposes; commercial republication/sale or broad redistribution REVIEW_REQUIRED/obtain written permission. Exact EPSS dataset-specific rights and whether terms govern every mirror UNKNOWN. Do not assume software repo licensing applies to score content.

**Valor y límites:** Daily, CVE-keyed predictive exploitation-probability signal useful for prioritization; percentile is relative ranking. EPSS estimates observed exploitation over next 30 days, not severity, organizational risk, actual asset exposure, or confirmation that a CVE was exploited. Combine with environment context and confirmed-exploitation sources; no exploit code/PoCs accessed.

### 7. SSVC / CISA y CERT/CC (priorización de vulnerabilidades)

**Source / publisher:** CISA; Carnegie Mellon University Software Engineering Institute (SEI) / CERT/CC. **Domain:** vulnerabilities and response prioritization. **Priority suggested by this profile:** medium-high for guidance and internal policy automation; low as a vulnerability-data feed. Do not ingest inferred decisions as facts without authorship, context, date, and tree version. **Confidence:** high for the official purpose description, CISA values, PDF/JSON export, resources/repository, and license within the declared scope; medium for point-in-time release status; low/UNKNOWN for synchronization, full download, contractual cadence, and CISA content-reuse rights.

**URL canónica:** https://certcc.github.io/SSVC/ [45] [46] [47] [48] [49] [50] [51] [52]

**Verified access and formats:** CISA says the calculator exports user-entered decisions as PDF or JSON; this is an export of user-entered decisions, not an official prioritized-vulnerability feed. The CERT/CC repository describes Markdown documentation/graphics and CSV/JSON data files, plus JSON schemas, examples, and decision tables. Public GitHub browsing access was observed; bulk/versioned download via Git was not evaluated and is not necessary here. No code/PoC was executed or downloaded. No API endpoint is inferred. [45] [46] [47] [48]

**Verified endpoints:** https://certcc.github.io/SSVC/ — CERT/CC documentation; HTTPS; public web access observed. https://www.cisa.gov/ssvc-calculator — CISA calculator; HTTPS; public web access observed. https://github.com/CERTCC/SSVC — identified official source repository; no remotely synchronized API/data source was verified. [45] [46] [47] [48] [49]

**Full download:** UNKNOWN for a complete centralized dataset download. CERT/CC publishes versioned documents/resources in the repository; CISA publishes a PDF guide and offers an interactive calculator. No single ZIP/dump or API for downloading results was verified; there is no claim that the calculator contains the entire CERT/CC data catalog.

**Incremental updates / cadence / history:** UNKNOWN / not documented as a consumable source protocol. No delta feed or pagination mechanism was verified; changes visible through GitHub history/releases are not equivalent to a stable synchronization API. **Cadence:** No fixed schedule was found for updates to the methodology or calculator. Repository releases/history show periodic changes (e.g. v2026.6 adds BOD 26-04 support; 2026.7 and 2026.10) without a promised frequency; the CISA guide reviewed is a November 2022 publication. **History:** CERT/CC/SSVC retains GitHub history and releases; notes include model/table, calculator, and schema changes. The releases page reviewed showed 2026.10.0 as the latest release at the 2026-11-14 review. The CISA calculator identifies Dryad – SSVC Calc App (CISA Coordinator v2.0.3) and also references SSVC version 2 (October 2020). Do not assume those numbers represent the same model version.

**Limits and authentication:** Public web and repository resources were observed without authentication for read access. Download/API limits, quotas, pagination, and SLA: UNKNOWN/not verifiably applicable to these web resources. The calculator requires user interaction to enter decisions; no documented API endpoint was identified. Do not infer scraping or form automation.

**Product and version identity:** CISA decision identifiers: Track, Track*, Attend, Act. The CISA guide defines exploitation, technical impact, automatable, mission prevalence, and public-wellbeing impact inputs; its values/tree are a customized model. Calculator: CISA Coordinator v2.0.3 (observed label) and SSVC v2 methodology reference (October 2020). CERT/CC SSVC is a modular multi-stakeholder methodology, with distinct models/decision tables and CSV/JSON/schema files; it is not a universal CVE database and does not by itself provide an inventory of vulnerable products/versions. A CVE may be entered into the calculator as a field, but SSVC is not documented as publishing an exhaustive CVE identifier.

**License and redistribution:** Conservative stance: REVIEW_REQUIRED before storing or redistributing content. The root CERTCC/SSVC LICENSE specifies CC BY-NC 4.0 for the work's material and warns that different directories have different licenses; it delimits an MIT(SEI)-style license for specified files/software in `.github/` and `.agent/`, which must not be generalized to the entire repository. Separate the license for documentation/data content from client software; confirm the license applying to each path/artifact, including CSV/JSON tables, docs, calculator, and dependencies. The CISA guide/calculator did not show an unambiguous content license in the evidence reviewed: UNKNOWN; Distribution Statement A alone does not remove the need to verify copyright/terms. **Controls:** CERT/CC attribution and copyright notice are required for uses under the stated license; CC BY-NC 4.0 prohibits commercial use under that license, and uses outside it require SEI authorization (permission@sei.cmu.edu), according to the root LICENSE. Software identified as MIT(SEI)-style may be copied/modified/distributed/sold subject to its conditions and notice, but the directory/file scope must be checked before use; do not attribute that license to global content. CISA: permission to reuse/redistribute/commercialize/publish text, exports, or calculator content is UNKNOWN—legal review is required before republication. Linking/attributing the source does not replace licensing.

**Value and limitations:** Useful as a human decision framework and contextual prioritization method, with official CISA documentation and CERT/CC multi-stakeholder models, decision tables, and calculator; it provides categories/criteria, not universal objective ratings or a ready-to-synchronize list of evaluated CVEs. This profile limits the source to the SSVC methodology/documents/calculator: CISA and CERT/CC have distinct trees, scopes, terminology, and artifacts; do not merge them into one score. UNKNOWN: feed, stable API, vulnerability coverage, cadence, full dump, and CISA redistribution terms. Exploitation is metadata only; do not collect or redistribute PoCs.

### 8. CERT/CC Vulnerability Notes (advisories)

**Source / publisher:** CERT Coordination Center (CERT/CC), Software Engineering Institute, Carnegie Mellon University. **Domain:** vulnerability advisories / coordinated vulnerability disclosure. **Priority suggested by this profile:** high. **Confidence:** high for documented endpoints, public API authentication, fields, and restrictions on the historical archive; medium for current operation/cadence; low/UNKNOWN for current complete bulk export, API rate limits/pagination, and current content license.

**URL canónica:** https://www.kb.cert.org/ [53] [54] [55] [56] [57] [58] [59] [60]

**Verified access and formats:** Vulnerability Notes API: JSON; documentation also shows CSAF 2.0 under `/csaf/`. The API is public without authentication, according to primary documentation. Public individual pages and HTML search are available; web search shows pagination (`?page=2`, etc.). Authentication was not independently verified for every endpoint beyond the documented statement that the Vulnerability Note API requires no authentication. [53] [54] [55] [56]

**Endpoints comprobados:** https://kb.cert.org/vuls/api/{VU_NUMBER}/ — nota individual JSON (ejemplo oficial: /vuls/api/257161/); https://kb.cert.org/vuls/api/{VU_NUMBER}/vuls/ — vulnerabilidades asociadas; JSON (ejemplo oficial); https://kb.cert.org/vuls/api/{VU_NUMBER}/vendors/ — registros/estados/declaraciones de proveedores; JSON (ejemplo oficial); https://kb.cert.org/vuls/api/{VU_NUMBER}/vendors/vuls/ — estado de proveedor por vulnerabilidad; JSON (ejemplo oficial); https://kb.cert.org/vuls/api/vuls/cve/{CVE_ID}/ — búsqueda por CVE; JSON (ejemplo oficial); https://kb.cert.org/vuls/api/{YEAR}/summary/ y /vuls/api/{YEAR}/{MONTH}/summary/ — listas resumidas por periodo (rutas documentadas con ejemplos); https://kb.cert.org/vuls/api/{YEAR}/{MONTH}/ — notas publicadas del periodo; https://kb.cert.org/vuls/api/vendors/{YEAR}/{MONTH}/summary/ y /vuls/api/vendors/{YEAR}/{MONTH}/ — registros de proveedores (documentados); https://kb.cert.org/vuls/api/{VU_NUMBER}/csaf/ — advisory específico en CSAF 2.0; ejemplo documentado; https://www.kb.cert.org/vuls/search/ — búsqueda web por palabra clave, proveedor y año; https://www.kb.cert.org/vuls/bypublished/desc/ — listado web por publicación con paginación observada [53] [54] [55] [56] [57]

**Full download:** UNKNOWN for a current complete dump of all notes through the API. Official documentation exposes individual-note paths and time-bounded/summary lists, but does not document a bulk-download endpoint or promise completeness. The Vulnerability-Data-Archive repository contains a historical archive of converted JSON exports, covering almost all non-sensitive content from approximately May 1998 through its last publication on 2020-06-03; it was explicitly superseded by the VINCE API and is no longer maintained.

**Incremental updates / cadence / history:** No formal delta, cursor, webhook, or synchronization-token mechanism is documented. Monthly/yearly routes and Published/Public/Updated indexes allow segmented queries; using last-update/revision dates for reconciliation would be a client implementation, not a guaranteed delta capability. The historical archive's Git history does not provide synchronization for current notes. **Cadence:** UNKNOWN as an interval/SLA; no fixed publication cadence was found. The database page shows recent notes, and the list ordered by publication/update shows activity, but these examples verify only observed activity. **History:** Each record exposes Date First Published and Date Last Updated; the field documentation defines Document Revision as a revision number. An example CSAF API record includes `revision_history`/version and release dates. The historical archive has a delivery changelog, with its last release on 2020-06-03. An API endpoint to retrieve every historical version of each note was not verified.

**Límites y autenticación:** Sin autenticación para Vulnerability Note API según documentación oficial. UNKNOWN: límites de tasa/cuotas, máximo de resultados, paginación API y política de disponibilidad. El índice HTML demuestra paginación (?page=2) hasta 243 páginas en la muestra extraída; no extrapolar ese esquema al API. Cobertura limitada a notas coordinadas/publicadas y datos no sensibles; el archivo advierte datos incompletos e inconsistentes y que solo aproximadamente 6% de informes fueron analizados/coordinados/escritos/publicados como notas.

**Product and version identity:** CERT VU# identifiers (usually 4–6 digits; the API uses the number in the path); CVE IDs and CSAF/CVSS references. Documented fields include title, affected products/vendors and status (Affected/Not Affected/Unknown), vendor statements, solution, references, dates, revision, and CVSS metrics. The sample CSAF note warns that the advisory is limited and primarily identifies vendors, not specific products. Product/version specificity varies by note and vendor statement; there is no universal version schema guaranteeing coverage.

**License and redistribution:** Current note/API CONTENT: REVIEW_REQUIRED. API documentation provides public access but does not grant a content reuse license; the sample CSAF disclaimer is “AS IS” and provides no warranty—it is not a license. Historical GitHub archive: its LICENSE allows free external distribution only of material in full and unmodified; other external and commercial uses require SEI permission, with an exception for U.S. Government entities. Do not automatically extend that license to current content served by the API. Client software/tools in the archive have separate licenses and are outside this profile. **Controls:** Do not republish or redistribute current content, whether in full, modified, or commercial form, without confirming permission/license with SEI/CERT/CC (REVIEW_REQUIRED). The historical archive has specific conditions: external reproduction must be complete, unmodified, and free; other external and/or commercial use requires permission (permission@sei.cmu.edu); preserve copyright and warranty notices where applicable. Attributing CERT/CC/SEI and linking the source note is a conservative practice; CERT® marks are registered trademarks of Carnegie Mellon University. Avoid sensitive/non-public content and do not collect PoCs; this profile covers public notes and exploitation-reference metadata only.

**Value and limitations:** Primary source of coordinated advisories, with summaries, impact, mitigations, vendor statements, CVE/CVSS, and dates; valuable for multi-vendor vulnerabilities. It is not universally exhaustive (the site itself points to NVD for more complete public reports). Product/version detail may be absent, statuses may be uncertain, public coverage is selective, and historical data is incomplete. No PoCs/code were inspected or downloaded.

### 9. VulnCheck Known Exploited Vulnerabilities (KEV)

**Fuente / editor:** VulnCheck, Inc.. **Dominio:** vulncheck.com. **Prioridad sugerida por la ficha:** high. **Confianza:** alta para endpoints, acceso, campos, rate limit y atribución documentados; media para alcance de permisos por conflicto aparente con términos generales; UNKNOWN para cadencia/historial/deltas específicos.

**URL canónica:** https://docs.vulncheck.com/community/vulncheck-kev/introduction [61] [62] [63] [64] [65] [66] [67] [68] [69]

**Acceso y formatos verificados:** JSON legible por máquina; esquema/documentación presenta campos de cadena, arrays, fechas y objetos.; Acceso por dashboard y API; cuenta VulnCheck Community y token API para llamadas programáticas. [61] [62] [63] [64]

**Endpoints comprobados:** GET https://api.vulncheck.com/v3/backup/vulncheck-kev — solicita enlace a backup completo; Bearer token requerido.; GET https://api.vulncheck.com/v3/index/vulncheck-kev — índice paginado documentado por API general; Bearer token requerido. [61] [62] [63] [64] [65]

**Descarga completa:** Documentada copia completa mediante /v3/backup/vulncheck-kev; el endpoint devuelve enlace de descarga. Descarga requiere token. No se ejecutó ni descargó el dataset; disponibilidad efectiva de URL/retención no probada.

**Incremental / cadencia / historial:** UNKNOWN para KEV: la API general documenta cursor paginado y filtros de fechas/_timestamp, pero no hay procedimiento incremental o garantía de delta específico de KEV verificado. Cadencia: UNKNOWN; la documentación revisada no especifica calendario/frecuencia de publicación. El material promocional describe inteligencia real-time, no un SLA/cadencia contractual. Historial: UNKNOWN como historial de snapshots/versiones. Los registros documentan date_added y la API general _timestamp; no se verificó archivo público de revisiones.

**Límites y autenticación:** Token Bearer obtenido tras registro Community. Community API: 1.000 solicitudes/minuto, 429 al exceder (límite común endpoints). API general índice: predeterminado 100 documentos/página, admite limit, start_cursor y cursor (_meta.next_cursor); documentación muestra también filtros lastModStartDate/EndDate. Máximo práctico/límite de página específico KEV: UNKNOWN.

**Identidad de producto y versiones:** Registro de ejemplo: CVE (array), vendorProject, product, vulnerabilityName, dates, required_action, knownRansomwareCampaignUse, vulncheck_reported_exploitation (URLs y fechas), vulncheck_xdb (xdb_id, URL y metadatos). No se conoce versionado de esquema; ejemplos usan fechas RFC3339Nano según API general. Referencias XDB son metadata/enlaces, no autorización para obtener PoC.

**Licencia y redistribución:** No se encontró licencia abierta formal para el contenido. FAQ/atribución oficial dice KEV gratis y permite uso de datos total o parcial, incluso públicamente y en productos open-source o comerciales, sin costo, condicionado a atribución prominente. La cláusula genérica de Service Terms limita distribución de Service Data y prohíbe disponibilizarlo gratis/open-source; alcance contractual respecto al KEV Community no queda resuelto por las fuentes consultadas. Disposición conservadora: REVIEW_REQUIRED antes de redistribuir/publicar dataset o derivados sustanciales; no etiquetar como dominio público/CC/OSI. Controles: Atribución prominente obligatoria, identificando los datos como VulnCheck Known Exploited Vulnerabilities o VulnCheck KEV. Documentación afirma inclusión en producto comercial u open-source sin costo si hay atribución; límites exactos de republicación masiva/cache y relación con Service Terms: REVIEW_REQUIRED (contactar community@vulncheck.com).

**Valor y límites:** Catálogo de vulnerabilidades reportadas explotadas en el mundo real, incluye todas las de CISA KEV y cobertura adicional; incluye citas/evidencia y metadata de referencia a XDB. No representa el producto comercial completo. La ficha cubre únicamente VulnCheck KEV, no NVD++, Initial Access Community, Attacker Infrastructure ni VulnCheck XDB como fuentes independientes.

### 10. OSV database / APIs / bulk

**Fuente / editor:** OSV.dev (Google/OpenSSF project; aggregates upstream advisory sources). **Dominio:** Vulnerability advisories for open-source software. **Prioridad sugerida por la ficha:** high. **Confianza:** high for official documented URLs, formats, API limits, and mixed-source licensing; medium for endpoint-level details not displayed in the overview; low/UNKNOWN for cadence interval, revision history, auth, pagination, and legal clearance of downstream aggregate use.

**URL canónica:** https://osv.dev/ [70] [71] [72] [73] [74] [75] [76] [77] [78]

**Acceso y formatos verificados:** Bulk records are OSV Schema JSON; all.zip is a ZIP archive.; Changes index is CSV: ISO modified timestamp plus ecosystem path/ID globally; ecosystem-local CSV omits ecosystem prefix.; Bulk is documented as publicly downloadable over HTTPS/GCS; API uses REST/JSON.; API authentication requirement: UNKNOWN; published API documentation does not specify one.; No code, PoCs, or exploit material accessed or downloaded. [70] [71] [72] [73]

**Endpoints comprobados:** https://api.osv.dev/v1/query (query a package version or commit; JSON REST API); https://api.osv.dev/v1/querybatch (batched queries; JSON REST API); https://api.osv.dev/v1/vulns/{id} (retrieve vulnerability by OSV ID); https://storage.googleapis.com/osv-vulnerabilities/all.zip (documented full-database archive URL); https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv (documented global modified-record index); https://storage.googleapis.com/osv-vulnerabilities/{ECOSYSTEM}/all.zip (documented ecosystem archive pattern); https://storage.googleapis.com/osv-vulnerabilities/{ECOSYSTEM}/{ID}.json (documented individual-record pattern); https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt (documented ecosystem list) [70] [71] [72] [73] [74]

**Descarga completa:** Official documentation calls gs://osv-vulnerabilities/all.zip the full dump, including withdrawn records; HTTP URL documented by bucket path convention is https://storage.googleapis.com/osv-vulnerabilities/all.zip. The browser extractor could not render the binary archive; its existence/content was therefore not independently tested by downloading it.

**Incremental / cadencia / historial:** Use global modified_id.csv or ecosystem-specific modified_id.csv; CSV rows are sorted reverse chronological by modified timestamp and identify records to fetch individually. Documentation says stop at a previously seen timestamp. No deletion/tombstone or checkpoint consistency semantics documented; withdrawn records are included in full archive, and records without ecosystem are exported under [EMPTY]. Cadencia: Exports are described as continuously exported; exact schedule, latency/SLA, and guaranteed refresh interval: UNKNOWN. Historial: OSV records carry modified timestamps (and may include published/withdrawn). The bulk change index identifies latest modified record; a complete immutable revision history or historical snapshots is not documented: UNKNOWN.

**Límites y autenticación:** Official API docs say currently no API rate limits; HTTP/1.1 response size limit 32 MiB, no response-size limit with HTTP/2. API pagination: UNKNOWN/not documented on overview. Authentication: UNKNOWN/not specified. Bulk CSV is streamable and sorted newest first; no pagination mechanism or download-size limits documented.

**Identidad de producto y versiones:** OSV schema record has id, aliases, affected[].package.ecosystem/name/purl; affected ranges may specify SEMVER or GIT events (introduced/fixed/last_affected/limit), and versions may enumerate affected versions. OSV IDs follow database-prefixed identifier conventions; record contents and ecosystem coverage vary by contributing source. References are metadata URLs; do not retrieve or execute exploit content.

**Licencia y redistribución:** Do not assign one blanket license to aggregated OSV content. Official data-source page lists differing upstream licenses (including CC-BY, CC0, MIT, BSD, Apache-2.0, CC-BY-SA, and CC-BY-NC-ND) and also OSV-maintained converted datasets. Treat per-record/source content licensing as mixed and REVIEW_REQUIRED; source-level license/attribution must be preserved and checked before redistribution or publication. OSV.dev software repository is Apache-2.0, but that software license does not license all aggregated advisory content. OSV Schema repository is separately licensed (see its LICENSE); neither software/schema license establishes blanket data rights. Controles: Bulk availability does not itself grant uniform rights to every record. Before redistribution, commercial use, or publication, resolve each contributing dataset's terms, attribution, share-alike/noncommercial/no-derivatives restrictions and any conversion-specific terms. Preserve provenance/attribution; follow applicable license notices. Mixed-content redistribution clearance: REVIEW_REQUIRED.

**Valor y límites:** Useful canonical interchange data with full dump, per-ecosystem archives, individual JSON records, modification indexes, and lookup/batch API. Broad ecosystem coverage but source-dependent completeness and licensing; exports are not a single uniformly licensed work. Exact refresh interval, stable revision history, authentication and API pagination remain undocumented/UNKNOWN. One ficha covers the OSV aggregate; upstream sources/converters and their licenses are not individually cataloged here.

### 11. GitHub Advisory Database

**Fuente / editor:** GitHub. **Dominio:** github.com. **Prioridad sugerida por la ficha:** high. **Confianza:** high para endpoints/campos y licencia declarada del repo; medium para posibilidad de sincronización histórica; baja/UNKNOWN para bulk completo, cadencia global y alcance de licencia de cada dato upstream.

**URL canónica:** https://github.com/advisories [79] [80] [81] [82] [83] [84] [85] [86] [87]

**Acceso y formatos verificados:** REST API: JSON; Accept: application/vnd.github+json; documentación ejemplifica X-GitHub-Api-Version: 2026-03-10.; Repositorio: advisories individuales en formato JSON OSV; público.; API permite acceso sin autenticación a recursos públicos; tokens finos opcionales sin permisos requeridos para estos endpoints. [79] [80] [81] [82]

**Endpoints comprobados:** GET https://api.github.com/advisories — lista de advisories globales; admite filtros documentados, incluidos ghsa_id, cve_id, ecosystem, type, published, updated, modified, before/after, per_page.; GET https://api.github.com/advisories/{ghsa_id} — advisory individual por GHSA ID.; https://github.com/github/advisory-database — repositorio público con archivos individuales OSV organizados bajo advisories/github-reviewed/ y advisories/unreviewed/. [79] [80] [81] [82] [83]

**Descarga completa:** El repositorio github/advisory-database es público y contiene archivos de advisories individuales; GitHub documenta ese repo como espejo de su base de advisories. El README no documenta un endpoint/archivo de snapshot completo ni garantiza exhaustividad temporal; por tanto, procedimiento de descarga completa/snapshot y correspondencia exacta con la base web: REVIEW_REQUIRED. No se afirma que exista endpoint bulk. El repositorio git expone historial, sujeto a verificación de cobertura y sincronización.

**Incremental / cadencia / historial:** El endpoint de listado admite modified/updated con fecha/rango y paginación cursor before/after desde Link, lo que posibilita consultas incrementales; no documenta cursor de sincronización estable, retención ni garantía de no omisiones. El repo publica cambios/historial Git, pero sincronización/cadencia exacta: REVIEW_REQUIRED. Cadencia: UNKNOWN como cadencia global documentada. Documentación indica que EPSS se sincroniza diariamente; esto solo corresponde al dato EPSS, no a la base entera. Historial: API devuelve published_at, updated_at, github_reviewed_at y withdrawn_at cuando proceda; repo git provee historial de commits/cambios. No se documenta una API de revisiones inmutable ni política de retención; withdrawn advisories pueden seguir localizables por GHSA.

**Límites y autenticación:** Lista: per_page máximo 100; cursores before/after tomados de Link; admite ordenación. 200, 422 (validación/spam) y 429 documentados. Público sin auth; rate limit general REST sin auth 60 req/h por IP, autenticado usual 5.000 req/h, además de límites secundarios/cambios. Respuesta por defecto excluye malware y muestra reviewed no-malware si no se especifican parámetros; incluir type=malware para malware. Límites específicos adicionales del endpoint: UNKNOWN.

**Identidad de producto y versiones:** GHSA-xxxx-xxxx-xxxx (alfabeto permitido 23456789cfghjmpqrvwx, letras minúsculas); también CVE cuando exista, CWE, CVSS 3.1/4.0, EPSS. Campos documentados de producto: ecosystem, nombre del paquete, vulnerable_version_range, first_patched_version; JSON API también identifica tipo, severidad, referencias, fechas y rangos. Ecosistemas incluyen Composer, Erlang, Go, GitHub Actions, Maven, npm, NuGet, pip, Pub, RubyGems, Rust y Swift; cobertura no universal.

**Licencia y redistribución:** El README del repositorio declara el proyecto/contenido del repositorio bajo CC-BY-4.0; el LICENSE contiene la licencia Creative Commons Attribution 4.0 International. Separar esta licencia de los clientes/software: no extenderla a clientes ni inferir permiso sobre servicios/API. Dado que la base agrega datos de múltiples fuentes, atribución/proveniencia de cada registro y alcance de licencia respecto de derechos de terceros: REVIEW_REQUIRED; aplicar CC-BY-4.0 como disposición conservadora solo al material expresamente cubierto por ese repositorio/licencia. Controles: CC-BY-4.0 permite compartir y uso comercial, sujeto a atribución razonable, enlace/URI a licencia y material, indicar modificaciones y conservar avisos suministrados; derechos de marca, privacidad y otros derechos no quedan licenciados. README declara CC-BY-4.0 para el repo. Para republicar/API de alto caudal o reventa del servicio, revisar términos/API GitHub; términos permiten suspender abuso/uso excesivo y mencionan posible acceso API por suscripción para alto throughput o reventa. Mantener procedencia/atribución por registro y REVIEW_REQUIRED para contenido de terceros/procedencia incierta.

**Valor y límites:** Fuente amplia de advisories CVE y GHSA sobre software de código abierto; útil para alertas, package/ecosystem/rangos de versiones, severidad y enlaces. Mezcla advisories revisados, importados no revisados y malware; por defecto API excluye malware. GitHub declara cobertura de ecosistemas soportados, no de todo el software. Los campos database_specific pueden cambiar sin aviso y algunos son internos; no son interfaz estable. No recolectar PoC ni inferir scraping/endpoints no documentados.

### 12. PyPI advisories and security metadata

**Fuente / editor:** Python Packaging Authority (PyPA) community-maintained advisory database; PyPI is operated by Python Software Foundation (PSF); OSV.dev provides integrated query service. **Dominio:** pypi.org. **Prioridad sugerida por la ficha:** high. **Confianza:** high for documented endpoints, payload fields and OSV pagination; medium for licensing scope; bulk export and cadence UNKNOWN

**URL canónica:** https://github.com/pypa/advisory-database [88] [89] [90] [91] [92] [93] [94] [95] [71] [96]

**Acceso y formatos verificados:** PyPI JSON API: unauthenticated HTTPS GET, application/json; Advisory repository: YAML records in a public GitHub repository; edits proposed by pull request; OSV query API: unauthenticated HTTPS POST with JSON request/response; use ecosystem value PyPI [88] [89] [90] [91]

**Endpoints comprobados:** GET https://pypi.org/pypi/{project}/json — project metadata; vulnerabilities array for latest release; GET https://pypi.org/pypi/{project}/{version}/json — release-specific JSON and vulnerability field (route described in JSON API documentation); POST https://api.osv.dev/v1/query — advisory lookup for a PyPI package and version; POST https://api.osv.dev/v1/querybatch — batch package/version lookup; response supplies vulnerability IDs and modified times; https://github.com/pypa/advisory-database/tree/main/vulns — source repository's advisory YAML records [88] [89] [90] [91] [92]

**Descarga completa:** UNKNOWN for a documented supported bulk-download API from PyPI. Repository records are publicly browsable as YAML and Git history; a complete repository/archive retrieval is technically possible, but no stable bulk endpoint, snapshot contract, or completeness/cadence guarantee was verified. OSV query endpoints are lookups, not a complete-feed download.

**Incremental / cadencia / historial:** No documented PyPI advisories delta/sync endpoint or cursor established. PyPI JSON has last_serial, but documentation does not establish that it is an advisory-only delta cursor. OSV per-query results include modified timestamps and pagination tokens; not a global delta feed. Git commit history can be inspected, but no synchronization SLA documented. Cadencia: UNKNOWN; source documentation describes human pull requests and automation allocating IDs after merge, but gives no schedule or freshness SLA. Historial: Advisories use OSV-style YAML, commonly IDs PYSEC-YYYY-N; existing records can be changed via pull request and new IDs assigned by automation after merge. Git repository commit history supplies revisions. PyPI JSON vulnerability objects include aliases, summary/details, fixed_in, id, link, source and withdrawn timestamp when applicable; withdrawn advises retraction. No immutable snapshot cadence documented.

**Límites y autenticación:** PyPI JSON endpoints are public and require no auth per documented examples; no advisory-specific rate limit documented. General PyPI API docs say no edge rate limiting currently, but asks consumers to avoid bursts and reserves right to prohibit irresponsible use. OSV docs state currently no API rate limits, HTTP/1.1 response max 32 MiB (no limit stated for HTTP/2); /v1/query paginates beyond 1,000 results or 20 seconds using page_token/next_page_token; querybatch pagination at 1,000 per query or 3,000 total. No API key documented.

**Identidad de producto y versiones:** Package ecosystem PyPI; names should follow ecosystem package name, version strings; PURL form pkg:pypi/{name}@{version} supported by OSV. Advisory IDs include PYSEC-YYYY-N and aliases can include CVE/GHSA; affected ranges/versions follow OSV schema. PyPI project JSON latest-release view is not sufficient for arbitrary version matching; use release-specific route or OSV query.

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED before bulk copying, republishing, or commercial redistribution. The advisory repository has a LICENSE file containing Creative Commons Attribution 4.0 International (CC BY 4.0) grant for that licensed material; comply with attribution, license-link, modification notice and no-endorsement requirements. Do not infer that license for PyPI's aggregate JSON/API fields, every advisory record, linked CVE content, PyPI package metadata or software clients. PyPI current Terms of Service distinguish included licenses from other user content; terms grant users specified reproduction/distribution/publication rights for non-included content but do not establish a blanket CC license for this separate advisory corpus or authorize resale. Verify record provenance and current license before reuse. Controles: For repository material confirmed under CC BY 4.0, commercial sharing and adaptation are permitted subject to attribution, license notice/link, modification indication, and no additional restrictions/endorsement. For PyPI/OSV aggregate content and third-party-sourced record portions: REVIEW_REQUIRED; no blanket redistribution/commercial/publication permission verified. Preserve source IDs, links, attribution and provenance; assess each record's upstream terms.

**Valor y límites:** High-value structured package vulnerability metadata with package/version ranges, fixed versions, advisory identifiers, aliases, references, and withdrawn status; useful for dependency-risk matching. This is a component group, not a single feed: PyPA community database is source corpus, OSV is integrated query API, PyPI JSON exposes per-project/release results. Coverage/matching can be incomplete or heuristic; PyPI says it is a package repository, not code auditor. No verified complete API export, delta contract, cadence SLA, or universal content license.

### 13. npm security advisories (GitHub Advisory Database; npm ecosystem)

**Fuente / editor:** GitHub; imports npm Security Advisories Database and other sources. **Dominio:** npm. **Prioridad sugerida por la ficha:** high. **Confianza:** medium: primary docs verify OSV storage, npm ecosystem coverage, GHSA IDs, CC-BY-4.0 statement, and npm CLI audit endpoints/payloads; complete download, exact export API behavior, cadence, endpoint limits/auth, and npm endpoint content rights remain UNKNOWN or REVIEW_REQUIRED.

**URL canónica:** https://github.com/advisories?query=type%3Areviewed+ecosystem%3Anpm [84] [87] [97] [98] [99] [100] [101] [102]

**Acceso y formatos verificados:** GitHub Advisory Database repository stores acknowledged advisories as individual OSV-format files; repository reports CC-BY-4.0 license for project content.; npm audit Bulk Advisory is JSON POST request/response keyed by package names and version lists; response includes advisory objects with name, url, id, severity, vulnerable_versions, title.; npm Quick Audit submits package-lock dependency tree and npm/node/platform/arch/node_env metadata; result format includes audit/advisory data; this is client interaction, not documented complete dataset export.; npm registry package metadata is JSON; package document includes all versions and metadata fields per registry API docs.; Public read access to npm registry and public GitHub repository is documented/observed; npm audit requires a client-generated dependency payload. Authentication requirements for anonymous advisory-file enumeration not fully verified; UNKNOWN where not stated. [84] [87] [97] [98]

**Endpoints comprobados:** https://registry.npmjs.org/-/npm/v1/security/advisories/bulk (npm CLI audit POST endpoint; request-scoped response, not verified bulk-download feed); https://registry.npmjs.org/-/npm/v1/security/audits/quick (npm CLI fallback endpoint; request-scoped; documented by npm CLI; current availability beyond documentation UNKNOWN); https://api.github.com/repos/github/advisory-database/contents/advisories (GitHub contents API path for repository data; API access is documented generically by GitHub, exhaustive pagination/rate behavior for this dataset not verified here); https://github.com/github/advisory-database/tree/main/advisories (repository advisory files; npm records are under npm ecosystem paths; no implied API contract); https://registry.npmjs.org/{package} (registry package metadata; not an advisory endpoint); https://registry.npmjs.org/{package}/{version} (registry package-version metadata; not an advisory endpoint) [84] [87] [97] [98] [99]

**Descarga completa:** GitHub repository is a public Git repository containing advisory files, so repository checkout can retrieve repository contents; no canonical, versioned npm-only complete archive/download endpoint or snapshot guarantee verified. npm Bulk/Quick Audit endpoints are POST query services and do not constitute full download. Registry package metadata is per-package, not an advisory corpus download.

**Incremental / cadencia / historial:** Git history / GitHub repository changes can support repository-level change tracking, but a stable public npm-only delta protocol or completeness/watermark contract was not verified. npm audit endpoints accept current dependency trees, not client-side delta cursors. Do not infer CouchDB replication endpoints from registry documentation. Cadencia: UNKNOWN: reviewed primary repository documentation describes curation and repository updates, but does not promise a fixed cadence or SLA. npm docs recommend recurring audits because advisory data may update at any time. Historial: Git repository provides commit history and individual advisory files; individual records can be revised via curated pull requests. GitHub says repository is a mirror, contributions route through a primary data source, and organization may make backwards-incompatible changes. npm audit response does not document a historical snapshot/revision query.

**Límites y autenticación:** No fixed record-count limit, pagination scheme, or rate limit for complete advisory dataset retrieval verified from source documentation. GitHub API has general API constraints, but this entry does not claim a specific limit. npm Bulk/Quick endpoints take POST payloads rather than page/cursor; npm CLI docs do not specify bulk payload size or endpoint auth for arbitrary consumers. Registry API search docs' page size limits concern search only and must not be applied to advisories.

**Identidad de producto y versiones:** GitHub advisory records have unique GHSA-xxxx-xxxx-xxxx identifiers; OSV records may include aliases such as CVE identifiers. npm ecosystem package identifiers are package names (including scopes); affected versions/ranges are described in OSV affected package/range fields. npm audit output advisory fields include name, url, id, severity, vulnerable_versions, title. Registry metadata identifies package and versions using name and version; package docs also include dist tags. Completeness/normalization of npm-specific identifiers is UNKNOWN.

**Licencia y redistribución:** Conservative: content redistribution/commercial/publication REVIEW_REQUIRED until confirming applicable license per record and attribution obligations. GitHub Advisory Database README states project is licensed CC-BY-4.0; this supports attributed reuse of covered repository content subject to license terms, but provenance, third-party references, imported records, and npm Registry security data terms may differ. Client software (npm CLI) licensing is separate from advisory content licensing. Do not assume registry metadata or audit response content is CC-BY-4.0. Controles: For GitHub Advisory Database material, preserve attribution and comply with CC-BY-4.0; verify record/source-specific rights and notices before republishing or commercial redistribution. npm documentation accessed here does not establish a blanket license for audit response/advisory content or registry metadata. Commercial use, public redistribution of raw npm endpoint results, and bulk republication: REVIEW_REQUIRED. No PoCs or exploit code included.

**Valor y límites:** Useful, maintained-by-curation security metadata for npm packages, with OSV machine-readable records and GHSA identifiers, plus npm's dependency-tree audit service. This is not one interchangeable 'npm advisories/registry security data' feed: distinguish GitHub Advisory Database npm ecosystem corpus from npm registry metadata and request-scoped npm audit endpoints. No independently verified complete npm-only export, guaranteed cadence, delta protocol, or rights grant for npm endpoints. Contains advisory metadata only in this proposed scope; do not fetch/execute package code or PoCs.

### 14. Sonatype Guide / OSS Index — componente y vulnerabilidades (incl. Maven Central)

**Fuente / editor:** Sonatype, Inc.. **Dominio:** Maven Central / Sonatype Guide. **Prioridad sugerida por la ficha:** medium. **Confianza:** medium; endpoints/formatos/transición verificados en documentación oficial; bulk, cadencia de vulnerabilidades, licencia/redistribución del contenido no verificados y marcados UNKNOWN/REVIEW_REQUIRED.

**URL canónica:** https://guide.sonatype.com/ [103] [104] [105] [106] [107] [108] [109] [110]

**Acceso y formatos verificados:** REST; OpenAPI 3.1 oficial; respuestas JSON y media type application/vnd.ossindex.component-report.v1+json para compatibilidad OSS Index.; API Guide requiere Bearer token según OpenAPI; API de compatibilidad requiere HTTP Basic (usuario OSS Index y token API). Plan/créditos y acceso dependen de cuenta; hay flujos anónimos/legacy en transición, REVIEW_REQUIRED para acceso anónimo vigente. [103] [104] [105] [106]

**Endpoints comprobados:** https://api.guide.sonatype.com/api/v3/component-report (POST; API de compatibilidad OSS Index, PURLs/versionados; máximo 128 componentes por solicitud); https://api.guide.sonatype.com/api/v3/authorized/component-report (POST; API de compatibilidad OSS Index; documentada en OpenAPI); https://api.guide.sonatype.com — host oficial de API; sus operaciones Guide incluyen búsqueda de componentes/vulnerabilidades, pero no se verifica descarga masiva de dataset [103] [104] [105] [106] [107]

**Descarga completa:** No se encontró documentación oficial que ofrezca descarga completa/exportación bulk del dataset de vulnerabilidades; UNKNOWN. La API documentada es de consulta, no se debe inferir un feed o scraping.

**Incremental / cadencia / historial:** No se verificó endpoint/feed de deltas, cursor de cambios ni paginación para extracción integral; UNKNOWN. La API ofrece búsquedas y reportes de componentes puntuales; no tratar como sync completo. Cadencia: UNKNOWN para datos de seguridad Sonatype/Guide. Central documenta que su índice de búsqueda de componentes se actualiza generalmente en pocos minutos tras publicar un componente; eso no establece cadencia del dataset de vulnerabilidades. Historial: No se verifica historial/versionado descargable de registros de vulnerabilidad ni snapshots; UNKNOWN. API expone metadatos/identificadores en consultas, sin garantía de changelog público.

**Límites y autenticación:** Compatibilidad POST /api/v3/component-report: máximo 128 PURLs por petición, cada uno debe incluir versión; autenticación HTTP Basic; puede responder 401/402, créditos consumidos/ restantes en cabeceras. API Guide usa Bearer JWT/PAT. Cuotas generales y paginación para toda búsqueda: REVIEW_REQUIRED; OpenAPI contiene API segmentadas, no bulk export documentado.

**Identidad de producto y versiones:** Vulnerabilidades por IDs CVE o identificadores Sonatype; componentes mediante Package URL (PURL) y, para compatibilidad OSS Index, cada PURL debe especificar versión. Los esquemas incluyen datos de componente y vulnerabilidad; Central publica artefactos en formato Maven 2. No es un dataset exclusivamente Maven: Guide cubre componentes multiecosistema.

**Licencia y redistribución:** Conservador: REVIEW_REQUIRED antes de copiar, redistribuir, publicar o usar comercialmente registros/datos de Sonatype. La disponibilidad gratuita de Central o de la consulta API no concede por sí sola licencia abierta sobre el contenido de inteligencia de vulnerabilidades. Licencia del contenido de datos: UNKNOWN. Licencia del software cliente/integraciones: separada y no determina licencia de los datos. Controles: No se verificó autorización general para redistribución, republicación de dataset, uso comercial ni atribución obligatoria/específica. REVIEW_REQUIRED en términos de servicio/contrato vigente de Guide y permiso escrito de Sonatype antes de publicación o redistribución. No atribuir licencia OSI al contenido por ser accesible mediante API.

**Valor y límites:** Cobertura de vulnerabilidades asociadas a componentes, identificadores CVE/Sonatype, informes por PURL y búsqueda de componentes; útil para enriquecimiento puntual de inventarios. No equivale a dataset abierto, exhaustivo ni descargable. El alcance es Sonatype Guide/OSS Index y puede incluir ecosistemas distintos de Maven. Migración oficial de OSS Index a Guide: corte 2026-04-28; deprecación del endpoint legado hasta sunset 2026-12-31.

### 15. Go Vulnerability Database

**Fuente / editor:** Go Security Team, Go project (Google). **Dominio:** go.dev / vuln.go.dev. **Prioridad sugerida por la ficha:** high. **Confianza:** high for documented API, schema, public access, bulk ZIP, and stated CC BY 4.0; medium for operational currentness; cadence/history guarantees UNKNOWN.

**URL canónica:** https://vuln.go.dev/ [111] [112] [113] [114] [115] [116] [117] [118] [70] [119]

**Acceso y formatos verificados:** API: GET only; no query parameters or specific headers required; JSON or gzip-compressed JSON selected by .json / .json.gz suffix.; Individual reports use OSV JSON; indexes provide JSON metadata.; Bulk database download is ZIP containing index and OSV files.; HTTP(S) and file:// database URLs are documented for govulncheck; canonical service uses HTTPS.; No API key/authentication requirement documented; pagination is not documented or needed for listed endpoints. [111] [112] [113] [114]

**Endpoints comprobados:** GET https://vuln.go.dev/index/db.json[.gz]; GET https://vuln.go.dev/index/modules.json[.gz]; GET https://vuln.go.dev/index/vulns.json[.gz]; GET https://vuln.go.dev/ID/$id.json[.gz] (documented example: /ID/GO-2022-0191.json); GET https://vuln.go.dev/vulndb.zip (bulk ZIP documented and reachable); https://vuln.go.dev/copyright [111] [112] [113] [114] [115]

**Descarga completa:** Documented full snapshot at https://vuln.go.dev/vulndb.zip containing all index and OSV files. Reachability verified; not unpacked or audited. Excluded reports are not served by the API. No specific file-size/download limit documented (UNKNOWN).

**Incremental / cadencia / historial:** No dedicated delta endpoint documented. Index metadata includes modified timestamps at database/module/vulnerability level; clients can compare indexes and retrieve individual reports via /ID/$id.json[.gz]. This is not described as a guaranteed change-feed protocol. Modified time may lag publication; do not treat as wall-clock invalidation signal. Cadencia: UNKNOWN: documentation says database modified timestamps can lag making modifications live but publishes no fixed update schedule or SLA. Live index retrieved during research showed modified=2026-10-01T20:24:15Z; bulk archive embedded index showed 2026-11-11T02:51:11Z, illustrating a possible update between requests; timestamps are observations, not a documented cadence. Historial: Each record has modified timestamp and GO-<YEAR>-<ENTRYID> identifier; indexes include latest modification metadata. No API for full historical versions/revision snapshots or guaranteed changelog documented (UNKNOWN). Repository x/vulndb contains internal source material but official access docs explicitly warn not to rely on its YAML, which may change without warning; it is not the public data API.

**Límites y autenticación:** No query parameters or specific headers; no auth requirement or pagination documented. Per-record and index endpoints have no documented rate, size, or request limits (UNKNOWN). Bulk ZIP offered. Legacy endpoints exist but are planned for removal and are not specified here; do not rely on them. Excluded reports are unavailable via API.

**Identidad de producto y versiones:** OSV schema; IDs are unique GO-<YEAR>-<ENTRYID>. Records describe affected Go modules/packages, standard-library package as stdlib and Go command as toolchain, affected versions/ranges and optional fixed versions; versions follow Go module/SemVer conventions. Package/symbol imports identify affected functions/methods and may include GOOS/GOARCH. Aliases may link IDs in other databases. Review status can be REVIEWED or UNREVIEWED; missing means REVIEWED. Conservative version mapping can produce false positives. Not a general cross-ecosystem source.

**Licencia y redistribución:** Conservative: report/content data explicitly stated by the canonical copyright page and repository to be CC BY 4.0; attribution required under CC BY 4.0. This is separate from repository/client source code (repository says Go source files use BSD-style license). Imported CVE and GitHub Advisory information are named as included sources; evaluate applicable upstream terms/attribution independently for redistributed derived content (REVIEW_REQUIRED). Do not assume the client software license governs records. Controles: CC BY 4.0 permits commercial reuse and redistribution subject to license conditions, notably appropriate credit, license link, and indication of changes; do not imply endorsement or impose additional restrictions inconsistent with license. Preserve record/source attribution where available and identify modifications. Review upstream CVE/GitHub Advisory notices and specific third-party content before redistribution/publication (REVIEW_REQUIRED). No separate no-commercial-use restriction identified for Go database content.

**Valor y límites:** High-value curated Go-specific vulnerability intelligence, with package/symbol-aware affectedness, version details, aliases and review status, suited to Go dependency risk assessment. The Go Security Team curates reports collected from sources including NVD, GitHub Advisory Database and maintainer submissions. Coverage is intentionally scoped/excludes some advisories; excludes are not available through the API. Content can be UNREVIEWED, version mapping may be conservative, and severity labels are intentionally omitted. Treat as one canonical source ficha; do not conflate the internal x/vulndb repository, govulncheck client, or pkg.go.dev browser as separate feeds.

### 16. RustSec Advisory Database

**Fuente / editor:** Rust Secure Code Working Group (repositorio rustsec/advisory-db). **Dominio:** rustsec.org. **Prioridad sugerida por la ficha:** Alta para inventario/auditoría de dependencias Rust; no sustituye fuentes multilenguaje ni evaluación de aplicabilidad.. **Confianza:** Alta para repositorio, esquema y reglas de licencia declaradas; media para ruta de ZIP crates.io pues deriva del patrón genérico documentado por OSV.dev, no URL citada literalmente por RustSec. Cadencia exacta, API RustSec específica y límites: UNKNOWN.

**URL canónica:** https://github.com/rustsec/advisory-db [120] [121] [122] [123] [70] [124]

**Acceso y formatos verificados:** Repositorio Git con advisories Markdown y front matter TOML; acceso público sin autenticación descrita.; Exportación OSV en tiempo real declarada por RustSec; acceso por archivo ZIP y API OSV. La documentación de RustSec no especifica la URL exacta de su consulta API; UNKNOWN.; OSV ofrece registros JSON por ID y ZIP por ecosistema, documentados por OSV.dev; el conjunto RustSec corresponde al ecosistema crates.io. [120] [121] [122] [123]

**Endpoints comprobados:** https://github.com/rustsec/advisory-db.git (repositorio Git público; URL de clonación oficial); https://rustsec.org/advisories/ (índice HTML humano); https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip (descarga OSV agregada por ecosistema, ruta conforme al formato documentado por OSV; no endpoint operado por RustSec); https://storage.googleapis.com/osv-vulnerabilities/crates.io/<ID>.json (formato de ruta OSV documentado para registros individuales; no endpoint operado por RustSec) [120] [121] [122] [123] [70]

**Descarga completa:** Sí: clon completo del repositorio oficial mediante git clone https://github.com/rustsec/advisory-db.git. Como exportación OSV, OSV.dev documenta ZIP por ecosistema; URL derivada de su patrón general y nombre de ecosistema: https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip. La documentación RustSec enlaza el ZIP sin exponer URL concreta. No descargué contenido/código.

**Incremental / cadencia / historial:** Repositorio Git permite obtener cambios vía historial/refs estándar (sin garantía contractual de delta específica). OSV documenta modified_id.csv y mecanismo por timestamp a nivel de base/ecosistema, pero no lo atribuye como API propia de RustSec ni fija aquí endpoint exclusivo RustSec. UNKNOWN para feed delta RustSec propio. Cadencia: RustSec declara exportación OSV “in real time”. No se documenta intervalo programado/SLA. Metadatos GitHub consultados al 2026-11-14: pushed_at 2026-11-13T12:33:20Z; evidencia puntual, no cadencia garantizada. Historial: Git es fuente versionada con historial de commits; página GitHub ofrece historial/repositorio. Esquema incluye ID RUSTSEC-YYYY-NNNN, fecha de divulgación y campo opcional withdrawn. El README advierte cambio de formato V3 mediante aviso histórico. Retención/SLA e inmutabilidad: UNKNOWN.

**Límites y autenticación:** Git y páginas públicas; sin auth documentada. No se documentan cuotas ni paginación para repositorio fuente o descargas ZIP. RustSec dice que también hay API OSV, pero no especifica ruta, paginación, límites ni autenticación de esa API: UNKNOWN; no inferir endpoints/API RustSec.

**Identidad de producto y versiones:** Registros sobre crates Rust publicados vía crates.io. ID primario RUSTSEC-YYYY-NNNN; aliases pueden incluir CVE/GHSA. Campos front matter: package, date, withdrawn opcional, categories, keywords, CVSS opcional; affected permite funciones/plataformas y versions usa selectores compatibles con Cargo, patched/unaffected. OSV es formato de exportación. Incluye vulnerabilidades y avisos informativos (p. ej. unmaintained/unsound); no representa todos los productos/software Rust.

**Licencia y redistribución:** El README declara dominio público para todo el contenido del repositorio excepto donde se indique otra cosa. Advisories importados de GitHub Advisory Database llevan license CC-BY-4.0 explícita y url de atribución; el default declarado para un advisory es CC0-1.0. No confundir con licencia del cliente rustsec/cargo-audit. Política conservadora para dataset agregado: mixed/record-level licensing; no redistribuir/publicar comercialmente el agregado hasta preservar y validar licencia/atribución por registro y resolver avisos con metadatos incompletos. UNKNOWN para permisos globales adicionales/términos de servicio. Controles: Contenido de avisos nativos declarado en dominio público; advisories importados GHSA bajo CC-BY-4.0 requieren atribución y URL fuente. Para publicación/redistribución/comercialización del agregado aplicar revisión registro por registro, conservar licencia y atribución, revisar modificaciones y cadena de procedencia; REVIEW_REQUIRED por mezcla y posibles derechos de terceros. No extrapolar la licencia de software cliente a los datos.

**Valor y límites:** Fuente primaria mantenida por Rust Secure Code Working Group; especializada en crates.io, útil para auditoría de dependencias Rust, con versiones afectadas/corregidas e identificadores. Incluye avisos informativos además de vulnerabilidades. Limitaciones: ámbito no universal; parte del contenido importado tiene licencia distinta; docs de RustSec no detallan endpoint API concreto, cuotas ni SLA.

### 17. RubySec Ruby Advisory Database (ruby-advisory-db)

**Fuente / editor:** RubySec community; GitHub repository maintained by rubysec contributors. **Dominio:** RubyGems ecosystem security advisories. **Prioridad sugerida por la ficha:** high. **Confianza:** medium-high for repository organization/schema/license caveat; medium for retrieval details; cadence and dataset-wide reuse permissions unverified

**URL canónica:** https://github.com/rubysec/ruby-advisory-db [125] [126] [127] [128] [129] [130] [131] [132]

**Acceso y formatos verificados:** Advisory files are YAML, organized by gems/<gem>/ and rubies/<implementation>/; public repository access; documented contribution via issue/pull request.; Identifiers used in advisory filenames/fields include CVE, GHSA and legacy OSVDB; advisories link to full advisory URL.; No official machine-readable HTTP API endpoint verified. Do not treat RubySec website archive or repository hosting interfaces as a documented API.; No code or PoCs retrieved or executed; descriptions treated as advisory metadata. [125] [126] [127] [128]

**Endpoints comprobados:** https://github.com/rubysec/ruby-advisory-db (public Git repository; directory tree and individual advisory files); https://github.com/rubysec/ruby-advisory-db/archive/refs/heads/master.zip (GitHub source archive endpoint; format endpoint inferred from GitHub standard archive convention, not directly tested); https://rubysec.com/advisories/archives/ (RubySec human-readable advisory archive; not an API) [125] [126] [127] [128] [129]

**Descarga completa:** The complete data is the public Git repository, including its gems/ and rubies/ trees. Git clone is the repository-native complete retrieval method; GitHub source ZIP is a platform archive option but was not directly tested here. No first-party release snapshot, API dump, or guaranteed immutable download endpoint verified.

**Incremental / cadencia / historial:** Git provides repository history and ordinary fetch/pull of changes; the rubysec/rubygems-advisories client documents downloading and updating the database. This does not establish a public API, a delta feed contract, or stable synchronization protocol for external consumers. Cadencia: No fixed or guaranteed publication cadence documented/verified; community contributions are accepted through issues and pull requests. Current activity/cadence is UNKNOWN. Historial: Git commit history provides repository revision history; no separate advisory revision field or immutable per-advisory revision protocol documented. For audit, pin a commit SHA and retain file history. Individual advisory date is public disclosure date, not necessarily record creation/update timestamp.

**Límites y autenticación:** Public repository access requires no authentication for ordinary reading/cloning; GitHub platform rate/availability limits may apply. No repository-specific pagination, record-count, API rate-limit, or authentication contract verified. GitHub web UI/API should not be mistaken for a RubySec-declared endpoint.

**Identidad de producto y versiones:** Schema identifies affected gem (required) or Ruby implementation engine (required for rubies/); optional library/framework/platform; CVE/GHSA/OSVDB; title, full-advisory URL, disclosure date, description, CVSS v2/v3/v4, unaffected_versions and patched_versions. Gem directory names align with Ruby libraries/gems on rubygems.org. Scope includes gems and Ruby implementations, not only RubyGems.org-hosted gem advisories.

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED for dataset redistribution or product use. Repository LICENSE.txt says submitted contributor-owned code/data are released to public domain, but expressly warns not all database material is public domain and identifies possible OSVDB-copyrighted material, requiring users of data in products/services to review OSVDB terms. This data license is distinct from license of the Ruby client software; client LICENSE terms must be reviewed separately. Do not assume all records are CC0/public domain. Controles: Attribution/redistribution/commercial/publication conditions are not uniformly established for the entire dataset. Per repository LICENSE, records of uncertain provenance (including possible OSVDB material) require rights/terms review before redistribution, commercial use, or publication. Preserve source URLs and record provenance; obtain legal review for bulk reuse. Client software rights do not determine content-data rights.

**Valor y límites:** Community-curated vulnerability metadata relevant to Ruby gems and Ruby implementations, with version constraints and external references; useful for dependency risk matching. Coverage/completeness, response time, freshness, and uniform licensing are not guaranteed. Scope is broader than RubyGems advisories alone. No undocumented API/scraping or exploit reproduction assumed.

### 18. Packagist Security Advisory Feed (FriendsOfPHP component)

**Fuente / editor:** Packagist.org; underlying FriendsOfPHP advisories are community-curated. **Dominio:** packagist.org; github.com/FriendsOfPHP/security-advisories. **Prioridad sugerida por la ficha:** high. **Confianza:** high for documented endpoints, response fields, source attribution and repo format; medium for license distinction; low/UNKNOWN for full export, cadence, quotas, history guarantees and content redistribution rights.

**URL canónica:** https://packagist.org/security-advisories/ [133] [134] [135] [136] [137]

**Acceso y formatos verificados:** Packagist API returns JSON; anonymous access documented.; FriendsOfPHP repository advisories are YAML files organized by Composer package name; the README gives required fields and validation guidance.; Repository access is public on GitHub; no supported bulk-feed/download mechanism beyond documented Packagist API verified here. [133] [134] [135] [136]

**Endpoints comprobados:** GET https://packagist.org/api/security-advisories/?packages[]=vendor/package (documented package query; multiple packages supported); GET https://packagist.org/api/security-advisories/?updatedSince=UNIX_TIMESTAMP (documented update query); No verified endpoint for a complete unfiltered download of all FriendsOfPHP records; do not infer one. [133] [134] [135] [136] [137]

**Descarga completa:** UNKNOWN. The documented API requires either package names or updatedSince; documentation does not describe a complete unfiltered snapshot/export. Repository is browsable publicly, but no full-download workflow verified for this catalog entry.

**Incremental / cadencia / historial:** Documented `updatedSince` timestamp parameter retrieves updates; cursor semantics, retention window, deletion/tombstone behavior, and snapshot-to-delta bootstrap procedure for this advisory endpoint are UNKNOWN. Cadencia: UNKNOWN; no fixed refresh/publishing cadence documented in reviewed primary sources. Historial: GitHub repository exposes commit/history features, but a stable advisory-level revision/change-log or guaranteed retention contract is UNKNOWN. Packagist API documents updates since timestamp but not revision history.

**Límites y autenticación:** Packagist API documentation marks advisory listing Anonymous; no auth required. Request must provide package list or updatedSince timestamp. Pagination, maximum package count, rate limits, delta retention, and endpoint-specific quotas are UNKNOWN. General API guidance requests User-Agent and advises max 10 concurrent requests (20 only for static files); this is guidance, not a verified advisory endpoint quota.

**Identidad de producto y versiones:** Packagist assigns PKSA IDs, primary for Composer; CVE and GHSA may also be present. API fields include advisoryId, packageName, title, link, cve, affectedVersions (Composer constraints), sources, reportedAt, composerRepository, and optional severity. FriendsOfPHP records use Composer package references (`composer://`), branch names, affected version constraints, fix time, title/link, and optional CVE. Not authoritative for referenced products per repository README.

**Licencia y redistribución:** FriendsOfPHP README and LICENSE state the repository is public-domain/unencumbered software (Unlicense-style dedication), permitting broad use of the software. REVIEW_REQUIRED for advisory CONTENT/data rights: the broad software license declaration does not independently establish rights or terms for third-party text, links, or all contributed advisory metadata. Packagist feed/content terms and license not established by reviewed docs. Conservative status: metadata-only internal use pending content-license review; no blanket content-license claim. Controles: FriendsOfPHP LICENSE permits copying, modifying, publishing, selling, and distribution of the software, commercial or non-commercial; README requests linking to official disclosure and cautions database is not authoritative. This does not conclusively resolve rights in contributed advisory content or Packagist-aggregated content. Attribution requirement: no explicit mandatory attribution verified; retain source links/IDs and attribute FriendsOfPHP/Packagist as provenance. Public/commercial republication of copied advisory text: REVIEW_REQUIRED.

**Valor y límites:** Useful Composer/PHP package vulnerability metadata and affected-version constraints; Packagist aggregates FriendsOfPHP and GitHub Security Advisories. One catalog record here covers the FriendsOfPHP component as surfaced through Packagist, not the independent GitHub advisory source. Not authoritative; incomplete coverage, full export/cadence/history and data redistribution rights are not established.

### 19. NuGet security advisories (NuGet.org VulnerabilityInfo feed)

**Fuente / editor:** Microsoft / NuGet.org; documentación oficial de Microsoft afirma que nuget.org deriva estos datos de GitHub Advisory Database y expone advisories revisados por GitHub para paquetes NuGet.. **Dominio:** nuget.org / NuGet V3. **Prioridad sugerida por la ficha:** high. **Confianza:** high para endpoints/protocolo/campos/alcance declarados; low/REVIEW_REQUIRED para licencia de contenido, redistribución y SLA.

**URL canónica:** https://data.nuget.org/v3/index.json [138] [139] [140] [141] [142] [143] [79]

**Acceso y formatos verificados:** Índice de servicio JSON; índice de vulnerabilidades JSON array de 1–16 objetos (@name, @id, @updated, comment opcional); páginas JSON con diccionario package-id minúsculo → array de {url, severity, versions}.; Acceso HTTP(S) público observado, sin login; forma de autenticación específica: UNKNOWN (NuGet API documenta el recurso, pero no autentica este feed público).; severity entero: 0 low, 1 medium, 2 high, 3 critical; versions usa sintaxis de intervalos NuGet; url referencia la información del advisory.; No se ha invocado API GraphQL de GitHub ni se propone scraping. [138] [139] [140] [141]

**Endpoints comprobados:** https://data.nuget.org/v3/index.json — índice de servicio vulnerability-only, verificado y anuncia VulnerabilityInfo/6.7.0.; https://data.nuget.org/v3/vulnerabilities/index.json — índice live publicado por el service index.; https://data.nuget.org/v3-vulnerabilities/2026.11.14.05.29.55/vulnerability.base.json — URL observada en el índice; acceso JSON comprobado.; https://data.nuget.org/v3-vulnerabilities/2026.11.14.05.29.55/2026.11.14.05.29.55/vulnerability.update.json — URL observada en el índice; el endpoint figura en el índice live, pero descarga independiente no comprobada.; https://api.nuget.org/v3/index.json — índice de servicio completo, identificado por documentación oficial como fuente alternativa audit-source; no es necesario usarlo para el feed de vulnerabilidades.; Las URLs base/update son versionadas y cambian; recuperar siempre el @id absoluto desde vulnerability index, no codificar la ruta observada.; https://github.com/advisories — base aguas arriba; no confundir con un endpoint NuGet ni deducir APIs alternas. [138] [139] [140] [141] [142]

**Descarga completa:** Sí: la documentación de VulnerabilityInfo dice que NuGet descarga el listado completo para búsquedas locales; la página base versionada se abrió y el JSON muestra cobertura por package ID, aviso y rango de versiones. El tamaño íntegro comprobado por extractor de la página base fue 842,176 caracteres. Para consumir estado vigente hay que combinar todas las páginas listadas en el índice; la descarga independiente del update no fue comprobada en esta revisión.

**Incremental / cadencia / historial:** Sí, mecanismo documentado de páginas base + update(s): NuGet combina archivos aditivamente; estrategia sugerida base periódica con datos completos y página updates con nuevos avisos desde última base. El índice incluye @updated y @id versionados para caché/detección. Eliminar/modificar advisories obliga a corregir la página previa; no es un log arbitrario de eventos. Consumidor debe refrescar el índice y aplicar páginas; no inventar cursor ni asumir que update es delta de borrado. Cadencia: Documentación: base actualizada periódicamente (ejemplo orientativo mensual) y updates cambian con nuevos advisories; sin SLA ni periodicidad exacta garantizada. Índice live observado el 2026-11-14 con @updated 2026-11-14T05:29:55.8176483Z para base y update; observación no demuestra frecuencia histórica. Historial: El esquema exige @updated por página, pero no ofrece historial/revisiones navegable ni retención garantizada de snapshots. IDs de advisory enlazan información externa; el feed puede reemplazar página base para reflejar modificaciones/redacciones. UNKNOWN si nuget.org conserva versiones anteriores.

**Límites y autenticación:** Sin paginación por solicitud descrita: indexa páginas completas. El índice está limitado por protocolo a 1–16 items y @name único, 1–32 caracteres, [A-Za-z0-9_-]; @id debe ser URL absoluta. La página base requiere descarga completa y la especificación no describe filtros por paquete/rango. Endpoint público observado; rate limits, límites de tamaño, SLA, condiciones de autenticación y retención: UNKNOWN. Evitar asumir límites de GitHub aplicables al feed NuGet.

**Identidad de producto y versiones:** Clave es Package ID NuGet en minúsculas invariantes; cada entrada aporta URL de advisory, severidad 0–3 e intervalo(s) versions en sintaxis NuGet. Fuentes de advisories pueden enlazar GHSA y/o CVE, pero el esquema del feed no tiene campos explícitos separados para CVE, GHSA, producto afectado, CVSS, fecha, descripción o versión corregida; esos datos solo se obtienen en el destino del advisory y su disponibilidad/licencia debe evaluarse aparte. No inferir versiones afectadas más allá del intervalo publicado.

**Licencia y redistribución:** REVIEW_REQUIRED para redistribuir/publicar el contenido de nuget.org: no se verificó licencia explícita aplicable al corpus transformado ni términos específicos de redistribución/comercialización. La fuente oficial declara procedencia GitHub Advisory Database; licencia de software cliente NuGet no concede derechos sobre advisories. Licencia upstream de GitHub Advisory Database y atribución deben confirmarse contra términos/licencia vigentes antes de reproducir contenido. Tratamiento conservador: almacenar/enlazar metadata operativa mínimamente necesaria, no republicar descripciones ni afirmar sublicencia; revisión legal requerida. Controles: No verificados permisos de redistribución, uso comercial, republicación pública ni atribución obligatoria para el feed ya transformado por NuGet.org. REQUIRES_REVIEW: comprobar licencia del contenido GitHub Advisory Database, términos de NuGet.org y licencias particulares del contenido vinculado. Atribuir NuGet.org/Microsoft como proveedor del feed y GitHub Advisory Database como fuente declarada es prudente, pero no sustituye autorización/licencia. Enlaces a advisories mejor que copiar sus textos; no incluir PoCs/exploit payloads.

**Valor y límites:** Fuente oficial, agregada, gratuita y directamente consumible para auditoría de dependencias NuGet; cubre advisories revisados por GitHub, también para paquetes no alojados en nuget.org. Feed de metadata de vulnerabilidades, no evaluación de exploitabilidad ni inventario exhaustivo de todas las vulnerabilidades; cobertura se limita a advisories que upstream revisa/incluye. No incluye en el esquema resumen, CVSS/CVE dedicado, evidencia/PoC ni historial completo. Mantener separado el software cliente libre de los derechos sobre datos/contenido. Revisado 2026-11-14.

### 20. Linux kernel security tracking (vulns.git / linux-cve-announce)

**Fuente / editor:** Linux kernel project; repository maintained by Linux kernel CVE assignment team (kernel.org CNA). **Dominio:** Operating systems / Linux kernel vulnerabilities. **Prioridad sugerida por la ficha:** high. **Confianza:** high for repository identity, Git formats, documented update model, and content/software license separation; medium for access behavior; low/REVIEW_REQUIRED for exact redistribution rights and archive bulk access.

**URL canónica:** https://git.kernel.org/pub/scm/linux/security/vulns.git/ [144] [145] [146] [147] [148] [149] [150] [151] [152] [153] [154] [155] [3]

**Acceso y formatos verificados:** Public Git repository and cgit-style browsable tree/log; no account indicated as required for public read/clone.; Published CVEs include .json (CVE submission record), .mbox (announcement email), .sha1 (fixing commit), and in HOWTO-described .cvss (CVSS 3.1 vector/rationale); repository README attributes CVE data to CVE Terms of Use.; CVE data records use CVE JSON; repository contains CVE_JSON_5.0_schema.json and CVE_JSON_5.1.1_schema.json.; Mailing-list archive is the announcement channel, not established here as a bulk-download API. No API or scraping interface is documented by the inspected source. [144] [145] [146] [147]

**Endpoints comprobados:** https://git.kernel.org/pub/scm/linux/security/vulns.git/ (repository web view); https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/ (root tree); https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/cve/ (CVE tree); https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/cve/published/ (published records tree); https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/HOWTO (repository guidance); https://lore.kernel.org/linux-cve-announce/ (officially cited announcement archive; extraction was blocked by anti-bot page during review); https://git.kernel.org/pub/scm/linux/security/vulns.git (HTTPS clone URL confirmed by repository page); git://git.kernel.org/pub/scm/linux/security/vulns.git (clone URL confirmed); https://kernel.googlesource.com/pub/scm/linux/security/vulns.git (alternate clone URL confirmed by repository page) [144] [145] [146] [147] [148]

**Descarga completa:** Supported in principle: complete public Git clone of vulns.git, including the tracked tree and Git history; repository page confirms HTTPS, git:// and kernel.googlesource clone URLs. HOWTO documents querying records from a local checkout. Full clone was not run/downloaded in this research. Mail archive full export/download mechanism: UNKNOWN.

**Incremental / cadencia / historial:** Use Git fetch/pull against the repository's public clone URL and compare commits/tree; Git history is present. No source-specific delta API or cursor protocol documented. Mail-list incremental subscription is described in the CVE docs. Cadencia: Documented repo HOWTO says it is updated with each new kernel release, stable and -rc. CVE documentation says assignments are announced frequently; release page characterizes stable updates as as-needed, usually weekly, and mainline releases every 9–10 weeks. No guaranteed exact schedule/SLA. Historial: Git commit history is publicly browsable at https://git.kernel.org/pub/scm/linux/security/vulns.git/log/ and accessible via clone; archive distinguishes reserved, published, rejected and returned states. Historical revisions/diffs are available through Git. Mailing list provides announcement history; archive access was anti-bot challenged in this check.

**Límites y autenticación:** Public repository read access; no auth requirement indicated for clone/browse. No pagination scheme, rate limit, file-size/quota limit, or stable API contract documented: UNKNOWN. Archive automated access is constrained by an anti-bot challenge seen during review. CVEs are assigned only for fixes in actively supported kernel.org stable branches under the documented process; applicability to a downstream/distribution kernel is user-specific.

**Identidad de producto y versiones:** Primary identifier is CVE-YYYY-NNNN; records correspond to Linux kernel project fixes and link to original fix commit IDs. Published records describe affected/fixed kernel versions; HOWTO lists JSON metadata, CVSS 3.1 details, announcement, and commit file. Product scope is upstream Linux kernel, not all Linux distributions or vendor kernels. Exact version ranges must be read per record and cross-checked against the target vendor/build.

**Licencia y redistribución:** Conservative: CVE record data is explicitly stated by vulns.git README to be under CVE-ToU (https://www.cve.org/Legal/TermsOfUse), with a copy in LICENSES/cve-tou.txt. Client scripts/tools are separately GPL-2.0-only per README. Do not apply software license to the CVE contents. Review current CVE Terms of Use before reuse; exact commercial/publication permissions and attribution requirements are REVIEW_REQUIRED because the terms page extraction yielded only a title in this check. Controles: Commercial redistribution, republishing full datasets, derived-feed publication, and required attribution: REVIEW_REQUIRED against current CVE-ToU; do not assume public Git access means unrestricted content license. For client software, observe GPL-2.0-only separately. Keep source/record identifiers and attribution when permitted; no independent blanket redistribution grant verified.

**Valor y límites:** High-value authoritative upstream CVE assignments and fix-commit tracking, published record files, announcement mail, and Git revisions. This is one upstream-kernel source rather than a complete vulnerability corpus: excludes or does not decide distro-specific applicability; not a vulnerability-report intake feed for unfixed issues; no documented API/structured delta feed. CVSS/context does not establish impact on a particular config/system. Exploit/PoC payloads are outside this catalog scope.

### 21. Debian Security Tracker — distribuciones

**Fuente / editor:** Debian Security Team. **Dominio:** Vulnerabilidades y estado de paquetes Debian por distribución. **Prioridad sugerida por la ficha:** Alta para análisis de exposición en ecosistema Debian; incorporación sujeta a revisión de licencia/contenido.. **Confianza:** Alta para URL del JSON, estructura visible y procedencia declarada; media para alcance de descarga completa (observado en respuesta directa); baja/UNKNOWN para cadencia, límites y términos de reutilización.

**URL canónica:** https://security-tracker.debian.org/ [156] [157] [158] [159] [160] [161]

**Acceso y formatos verificados:** HTTPS público, sin autenticación observada.; JSON UTF-8 agregado en /tracker/data/json; respuesta comienza con objeto JSON indexado por paquete fuente y CVE.; No asumir otros formatos de exportación ni API. [156] [157] [158] [159]

**Endpoints comprobados:** https://security-tracker.debian.org/tracker/data/json (volcado JSON agregado); https://security-tracker.debian.org/tracker/CVE-<CVE-ID> (página de CVE; patrón documentado por el tracker); https://security-tracker.debian.org/tracker/source-package/<source-package> (página de paquete fuente; patrón verificado en el sitio) [156] [157] [158] [159] [160]

**Descarga completa:** Sí: el endpoint JSON entrega un volcado agregado completo en una respuesta; extracción revisada reportó 370,713 caracteres originales. No hay evidencia de paginación para este endpoint.

**Incremental / cadencia / historial:** UNKNOWN. No se encontró endpoint de delta/since/cursor documentado. El repositorio Git de Debian es la procedencia declarada y permite revisar cambios Git, pero no inferir una interfaz incremental de consumo. Cadencia: UNKNOWN como calendario/SLA. El tracker es una base mantenida por el equipo de seguridad; no se encontró cadencia fija documentada. El endpoint refleja datos vivos al momento de consulta. Historial: La página principal atribuye los datos al repositorio Git security-tracker del equipo de seguridad Debian. Historial Git existe como procedencia del repositorio; frecuencia, retención y revisiones publicadas en el endpoint JSON: UNKNOWN.

**Límites y autenticación:** Acceso público HTTPS; autenticación no observada. Sin parámetros, límites, paginación o cuota documentados para JSON. Tamaño puede variar; verificar respuestas/tamaño e integridad al sincronizar. Límites de servicio UNKNOWN.

**Identidad de producto y versiones:** Identificadores: CVE y, en algunos registros, Debian bug number. Clave exterior: paquete fuente; releases/distributions y repositorios incluyen estado, versión instalada, fixed_version y urgency. No es inventario de binarios ni puntuación CVSS. Los nombres de distribuciones dependen del dataset vigente.

**Licencia y redistribución:** REVIEW_REQUIRED para el contenido/dataset. No se verificó licencia explícita de los datos ni permiso de reutilización, redistribución, publicación o uso comercial. No confundir con la licencia del software cliente/repositorio. Aplicar licencia conservadora: no asumir dominio público ni licencia libre; obtener revisión/autorización antes de redistribuir contenido sustancial. Controles: Atribuir a Debian Security Team y enlazar tracker/repositorio; la atribución no sustituye permiso. Redistribución comercial, republicación de dataset, derivados y extractos sustanciales: REVIEW_REQUIRED. Datos mezclan entradas derivadas de avisos Debian y fuentes externas (BTS, CVE/NVD), con posibles derechos/condiciones distintos.

**Valor y límites:** Cobertura útil del estado de vulnerabilidades en paquetes fuente Debian por distribución y versiones corregidas/no corregidas. La página oficial indica que el contenido se deriva de avisos DSA, CVE, NVD y BTS y que debe incorporarse a la base antes de aparecer. El registro se limita al agregado Debian Security Tracker distributions; no equivale a fuente completa de advisories ni CVSS. No ejecutar/descargar PoCs; esta investigación solo verifica metadatos.

### 22. Ubuntu Security Notices (USN) + OVAL; CSAF no verificado

**Fuente / editor:** Canonical Ltd. / Ubuntu Security Team. **Dominio:** ubuntu.com / security-metadata.canonical.com. **Prioridad sugerida por la ficha:** alta para avisos/parches Ubuntu; CSAF no evaluable hasta confirmar feed. **Confianza:** alta para endpoints y contenido OVAL documentado; media para límites por ausencia de contrato; baja/UNKNOWN sobre CSAF, licencia específica y bulk USN

**URL canónica:** https://ubuntu.com/security/notices [162] [163] [164] [165] [166] [167]

**Acceso y formatos verificados:** USN: HTML en páginas de avisos y listado público.; OVAL: XML comprimido en .bz2, descargable desde HTTPS; datasets USN, CVE y PKG, también OVAL para imágenes OCI/cloud.; CSAF: UNKNOWN; no se verificó feed ni endpoint CSAF publicado por Canonical. No inferir CSAF a partir de OVAL o VEX.; Ubuntu VEX es fuente/formato distinto (OpenVEX/JSON según https://ubuntu.com/security/vex), no se incluye como CSAF. [162] [163] [164] [165]

**Endpoints comprobados:** https://ubuntu.com/security/notices (listado/búsqueda web de USN); https://ubuntu.com/security/notices/<USN-ID> (página HTML individual; patrón ilustrado por https://ubuntu.com/security/notices/USN-1-1); https://security-metadata.canonical.com/oval/ (índice de descargas OVAL); https://security-metadata.canonical.com/oval/com.ubuntu.<release>.usn.oval.xml.bz2 (nomenclatura oficial OVAL USN; ejemplo focal: https://security-metadata.canonical.com/oval/com.ubuntu.focal.usn.oval.xml.bz2); https://security-metadata.canonical.com/oval/com.ubuntu.<release>.cve.oval.xml.bz2 y com.ubuntu.<release>.pkg.oval.xml.bz2 (tipos CVE y PKG expuestos en el índice); https://security-metadata.canonical.com/oval/oci.com.ubuntu.<release>.usn.oval.xml.bz2 (nomenclatura OVAL para imágenes oficiales cloud) [162] [163] [164] [165] [166]

**Descarga completa:** OVAL: índice público navegable con ficheros completos por release/tipo (el índice expone nombres, fechas modificadas y tamaños; comprobación documental, no se descargaron ficheros). USN: UNKNOWN si existe descarga completa/bulk oficial; la página consultada ofrece búsqueda/listado y páginas individuales. CSAF: UNKNOWN/no verificado.

**Incremental / cadencia / historial:** UNKNOWN para USN/OVAL: documentación revisada no anuncia API, delta, cursor, feed incremental ni mecanismo de sincronización. El índice OVAL refleja Modified por fichero, pero no documenta semántica de delta; actualización posible mediante re-descarga comparativa, no garantizada como protocolo. CSAF UNKNOWN. Cadencia: UNKNOWN: no se encontró cadencia formal. La lista OVAL presenta marcas Modified (por ejemplo, varios archivos con 2026-10-02); USN se emite cuando se corrige un problema de seguridad en un paquete Ubuntu oficial. No equivale a calendario garantizado. Historial: USN individual incluye ID/versionado con sufijo (ej. USN-1-1) y fecha de publicación; política completa de revisiones/versiones e historial accesible: UNKNOWN. OVAL indexa la última fecha de modificación del fichero, pero no historial de snapshots. VEX sí documenta documentos versionados e historial en GitHub, pero es componente separado y fuera de esta ficha. CSAF UNKNOWN.

**Límites y autenticación:** Acceso HTTPS público sin autenticación observada en páginas e índice; requisitos/rate limits: UNKNOWN. La página USN indica paginación/listado de 1–10 resultados de 11485 en la inspección, pero contrato, parámetros y límites: UNKNOWN. Índice OVAL estático/listado, sin paginación documentada. No asumir API ni scraping estable. CSAF UNKNOWN.

**Identidad de producto y versiones:** USN IDs (p. ej., USN-1-1), CVE IDs, release Ubuntu en nombre/datos OVAL (codenames como focal, jammy, noble; índice incluye releases y sabores como fips/realtime/bluefield), paquetes y versiones corregidas. La documentación OVAL enumera CVE_ID, USN, descripción, severidad, plataformas/release afectadas, título, fechas públicas y referencias. Cobertura: todas las releases Ubuntu soportadas según guía; índice incluye además registros antiguos/no necesariamente soportados. No confundir con inventario exhaustivo de producto comercial ni CSAF product tree.

**Licencia y redistribución:** CONSERVADOR: REVIEW_REQUIRED antes de republicación, uso comercial o redistribución de contenido. Términos generales de Canonical permiten mostrar/descargar/imprimir páginas para uso personal, educativo y no comercial; exigen conservar avisos de copyright/marca, y para otros usos piden verificar derechos/permisos. No se verificó licencia abierta específica aplicable al texto USN ni a los datos OVAL. Esto concierne al CONTENIDO; licencias del software cliente/herramientas OVAL son independientes y no determinan derechos sobre advisories/datasets. Controles: No asumir autorización para republicar, redistribuir comercialmente, crear espejo o publicar datasets derivados. Retener intactos avisos de copyright/marca en cualquier copia permitida. Solicitar revisión/permisos al titular para redistribución/publicación comercial o masiva; comprobar licencias incorporadas en cada artefacto si las hubiera. Atribuir como mínimo Canonical/Ubuntu Security Team y enlazar la fuente, sin que atribución sustituya permiso. CSAF no verificado.

**Valor y límites:** Fuente primaria de avisos de correcciones de seguridad Ubuntu; OVAL permite evaluación automatizada por release y distingue CVE/USN/paquetes, con ficheros completos descargables. Limitaciones: USN web no documenta API o bulk; sincronización incremental/cadencia/SLA y límites UNKNOWN; licencia del contenido no acreditada como abierta. CSAF no confirmado y debe tratarse como componente ausente/UNKNOWN, no como feed disponible.

### 23. Red Hat Security Data (distribuciones)

**Fuente / editor:** Red Hat Product Security. **Dominio:** security-vulnerability-data. **Prioridad sugerida por la ficha:** high. **Confianza:** high para API CSAF documentada, límites de página y licencia; medium para la descripción del catálogo; UNKNOWN/REVIEW_REQUIRED en políticas globales de auth, cuotas y descarga integral por componente.

**URL canónica:** https://access.redhat.com/security/data [168] [169] [170] [171] [172] [119]

**Acceso y formatos verificados:** CSAF/VEX: JSON y salida XML de la API CSAF, documentado.; OVAL/DS v2: definiciones de vulnerabilidades para RHEL y determinados productos adicionales; la página los declara en mantenimiento y previstos para depreciación.; OSV: registros derivados de CSAF para RPM; Red Hat recomienda consumirlos desde OSV.dev.; La página agrupa también SBOM, mapping repositorio-a-CPE, RSS de RHSA y diccionario CPE; formatos/URLs concretos de esos artefactos: REVIEW_REQUIRED.; Acceso de los endpoints de API ilustrados: HTTPS GET público en la documentación; autenticación para todos los recursos: UNKNOWN. [168] [169] [170] [171]

**Endpoints comprobados:** https://access.redhat.com/hydra/rest/securitydata/csaf.json — índice CSAF, observado y documentado; https://access.redhat.com/hydra/rest/securitydata/csaf.xml — índice CSAF XML, ruta documentada; https://access.redhat.com/hydra/rest/securitydata/csaf/<RHSA_ID>.json — documento individual, ruta documentada; https://access.redhat.com/hydra/rest/securitydata/csaf/<RHSA_ID>.xml — representación XML, ruta documentada; https://access.redhat.com/hydra/rest/securitydata/cve.json — ejemplo oficial de búsqueda de CVEs por advisory; ruta documentada en ejemplo; https://access.redhat.com/security/data — índice del conjunto de recursos publicados; no extrapolar rutas de descargas no visibles en esta revisión [168] [169] [170] [171] [172]

**Descarga completa:** La página oficial ofrece recursos en bruto y una sección Security Data Archive para archivos retirados, pero la extracción consultada no expuso las URL concretas de feeds/archivos; descarga completa y cobertura integral del conjunto: REVIEW_REQUIRED. El índice CSAF API pagina resultados, por lo que no equivale a un único volcado completo.

**Incremental / cadencia / historial:** CSAF API permite filtrar con after/before (fechas ISO 8601), created_days_ago y paginar; útil para sincronización incremental, pero la documentación no garantiza semántica de delta exhaustiva ni borrados en este endpoint. Para VEX/CSAF publicados como archivos, changelog menciona changes.csv, deletions.csv, index.txt y releases.csv; aplicabilidad por familia requiere revisar el índice/archivos concretos. No inferir un mecanismo común para OVAL/SBOM/OSV. Cadencia: Sin intervalo fijo general documentado. CSAF/API incluye advisories recientes y filtros temporales; RSS RHSA cubre advisories publicados en los últimos tres días. Changelog registra cambios puntuales (última entrada observada: 2026-09-21); cadencia de publicación por cada componente: UNKNOWN. Historial: Existe Security Data Changelog oficial con cambios de datos, correcciones y retiros. Los archivos retirados pueden encontrarse en Security Data Archive y, según changelog, familias CSAF/VEX mantienen metadatos changes.csv/deletions.csv; releases.csv registra fecha original de publicación de CSAF. Retención completa/historial de todas las revisiones de todos los feeds: UNKNOWN.

**Límites y autenticación:** CSAF índice: predeterminado primera página de 1000 resultados, ordenados por fecha; parámetros page (predeterminado 1) y per_page disponibles. Filtros documentados: before, after (ISO 8601), rhsa_ids, bug, cve, severity, package, created_days_ago e isCompressed (gzip predeterminado true). Límite máximo per_page, rate limits, autenticación/credenciales y políticas antiabuso: UNKNOWN. El ejemplo usa GET público y maneja estado HTTP, no documenta autenticación.

**Identidad de producto y versiones:** Identificadores reportados/documentados incluyen RHSA, CVE y Bugzilla; datos CSAF describen productos/ramas, paquetes RPM afectados y severidad. La página incluye mapping repositorio-a-CPE y diccionario CPE; el changelog refiere mapeos de versiones de producto (p. ej. RHEL, EUS/AUS/TUS/E4S). Versiones/arquitecturas exactas varían por advisory; no es un inventario universal de todas las distribuciones. OSV contiene datos convertidos de advisories para RPM.

**Licencia y redistribución:** El editor declara que los recursos vinculados en Security Data y sus representaciones alternativas por Security Data API están bajo Creative Commons Attribution 4.0 International (CC BY 4.0). Esta licencia se refiere al CONTENIDO/datos; no determinar la licencia de software cliente, scripts de ejemplo o componentes externos por inferencia. Reutilización sujeta a texto CC BY 4.0 y derechos de terceros, si los hubiera. Controles: Red Hat exige atribuir a Red Hat y enlazar el original al distribuir el contenido o una versión modificada. La declaración CC BY 4.0 permite reutilización y uso comercial sujetos a atribución, aviso de cambios y demás condiciones de la licencia; conservar metadatos/avisos y revisar condiciones de componentes/datasets de terceros. La autorización se aplica al contenido cubierto expresamente, no automáticamente al software cliente ni a otros recursos no enlazados.

**Valor y límites:** Fuente primaria del proveedor para estado de vulnerabilidades, advisories, componentes/productos afectados y datos de remediación Red Hat; útil especialmente para productos basados en RPM/RHEL. Es un catálogo amplio con componentes distintos (CSAF/VEX, OVAL, OSV, SBOM y metadatos), no una única API/feed homogéneo. OVAL v2 está en mantenimiento y se prevé su depreciación; OSV debe consumirse preferentemente desde OSV.dev. No asumir que los datos cubren todas las distribuciones ni que sus archivos comparten cadencia, delta o licenciamiento salvo declaración específica. No se revisó contenido de explotación; solo metadata de seguridad.

### 24. SUSE Security Advisories / CSAF / OVAL

**Fuente / editor:** SUSE LLC. **Dominio:** vulnerability-intelligence. **Prioridad sugerida por la ficha:** high. **Confianza:** high for official formats, stated cadence, CC-BY-4.0, and listed public directories; medium for historical/incremental behavior; REVIEW_REQUIRED for sync semantics, completeness guarantees, rate limits, and full authentication/access policy. Reviewed 2026-11-14.

**URL canónica:** https://www.suse.com/support/security/ [173] [174] [175] [176] [177] [178] [179]

**Acceso y formatos verificados:** CSAF 2.0 advisory documents: JSON, indexed by advisory; CSAF 2.0 VEX documents: JSON, indexed by CVE.; OVAL XML; patch-indexed and vulnerability/CVE-indexed sets; vulnerability sets include alternative fixed/not-affecting variants; per-service-pack files and bzip2 files exist.; CVRF also currently referenced by SUSE security-data article, but deprecated in favor of CSAF with supply planned to stop after end-2026.; Public HTTPS download/listing verified; authentication requirement not indicated for these public resources (UNKNOWN outside tested public paths). [173] [174] [175] [176]

**Endpoints comprobados:** https://ftp.suse.com/pub/projects/security/csaf/ (CSAF archive, years, index.txt, changes.csv, deletions.csv, LICENSE); https://ftp.suse.com/pub/projects/security/csaf/2026/ (year archive; JSON, .asc signatures and .sha256/.sha512 checksums visible); https://ftp.suse.com/pub/projects/security/oval/ (OVAL directory listing; product/version files and compressed variants); https://www.suse.com/support/update/ (human-facing advisory index; pagination visible; not treated as API); https://www.suse.com/support/security/oval/ (official OVAL docs); https://www.suse.com/support/security/csaf/ (official CSAF docs) [173] [174] [175] [176] [177]

**Descarga completa:** CSAF archive listing has per-year directories plus index.txt and changes.csv; OVAL has per-product/version full XML files and .bz2 alternatives. Full product/feed retrieval appears available through directory listings and direct objects; no single all-data bundle documented. Complete automated mirroring procedure and completeness guarantees UNKNOWN.

**Incremental / cadencia / historial:** CSAF archive exposes changes.csv and deletions.csv, which may support change tracking; semantics/schema for robust incremental synchronization not verified—REVIEW_REQUIRED. No OVAL delta feed documented; safest observed mode is fetch full per-product documents. Do not infer API or scraping contract. Cadencia: SUSE documents security data sets refreshed once a day during night time (article dated 2026-11-10). Advisory web pages update multiple times during working day. Actual FTP timestamps vary by feed/product; no stronger SLA verified. Historial: CSAF generation began February 2023 and includes past advisories/CVEs; archive organized by year from 2012 onward, with JSON signatures/checksums observed. Changes/deletions CSV exposed; revision semantics, retention guarantee, and stable revision history contract REVIEW_REQUIRED. OVAL includes historical/past-product files. Advisory IDs include SUSE-SU-YYYY:NNNN-N on advisory listing; CSAF archive includes product-family-prefixed identifiers (examples esba-, essa-, esea-).

**Límites y autenticación:** CSAF and OVAL directory indexes are public and large; no documented pagination for FTP indexes, rate limit, API, or authentication. SUSE update web listing shows numbered pages but is not claimed as an integration endpoint. Per-file sizes can be large (OVAL index indicates some XML hundreds of MB); plan bandwidth/storage and verify checksum/signatures. HTTP range behavior, rate limits, quotas UNKNOWN.

**Identidad de producto y versiones:** CSAF advisories and VEX CVE-indexed documents; OVAL definitions map CVE/security status to RPM/source-RPM package names and versions, with SUSE Linux Enterprise and openSUSE products. OVAL filenames encode product/release/service pack (e.g., suse.linux.enterprise.15-sp7.xml, opensuse.leap.16.0.xml). SUSE states data granularity is source RPM, so all generated binary RPMs may show same status although not all contain affected code. Product catalog and schema field mapping require implementation validation.

**Licencia y redistribución:** Content: SUSE CSAF and OVAL documentation expressly states Creative Commons Attribution 4.0 (CC BY 4.0); security-data blog says security data under Creative Commons but omits version, so for these specified feeds use the explicit CC-BY-4.0 statements. Client software/tool license is separate and UNKNOWN/not applicable to raw-feed content. Preserve attribution and license notices; confirm scope for any auxiliary pages/content before reuse. Controles: CC BY 4.0 permits redistribution, including commercial use, subject to attribution, license link, indication of changes, and no implication of endorsement; retain the archive LICENSE and per-document signature/checksum files where appropriate. Public/commercial redistribution of feed content is permitted under that license subject to terms; legal review recommended for bundled non-feed material, trademarks, or interpretations. Attribution format from SUSE not specified—REVIEW_REQUIRED.

**Valor y límites:** High-value primary vendor distribution security status and package fix data, with machine-readable CSAF/VEX and OVAL; historical coverage and daily refresh. Not a general vulnerability database. OVAL status is source-RPM-level and kernel livepatch logic has special cases; SUSE says OVAL expresses some livepatch relations that CSAF/CVRF cannot currently express. Feeds differ in granularity/purpose; keep CSAF advisory/VEX and OVAL as separately parsed components within this one broad source record. No exploit code/PoCs collected.

### 25. Alpine Linux security database (secdb)

**Fuente / editor:** Alpine Linux project. **Dominio:** Distribuciones Linux / vulnerabilidades y secfixes. **Prioridad sugerida por la ficha:** high. **Confianza:** high para endpoints, formatos, campos y licencia indicada; media para interpretación de cobertura/cadencia

**URL canónica:** https://secdb.alpinelinux.org/ [180] [181] [182] [183] [184] [185] [186] [187] [188] [189]

**Acceso y formatos verificados:** Descarga HTTP pública de ficheros JSON y YAML completos por rama/repositorio; endpoints comprobados para v3.24/main y community.; Sin API observada ni documentada; el índice de directorio es navegación estática. No inferir contrato de API/scraping. [180] [181] [182] [183]

**Endpoints comprobados:** https://secdb.alpinelinux.org/ (índice de ramas); https://secdb.alpinelinux.org/v3.24/ (índice de repositorios); https://secdb.alpinelinux.org/v3.24/main.json; https://secdb.alpinelinux.org/v3.24/main.yaml; https://secdb.alpinelinux.org/v3.24/community.json; https://secdb.alpinelinux.org/v3.24/community.yaml; https://secdb.alpinelinux.org/license.txt [180] [181] [182] [183] [184]

**Descarga completa:** Sí: JSON/YAML completos individuales por rama/repositorio, accesibles públicamente sin autenticación según endpoints verificados. No se verificó un único bundle completo de todas las ramas; deben enumerarse las ramas/repo files del índice.

**Incremental / cadencia / historial:** UNKNOWN. No se verificó endpoint de delta, cursor, feed incremental, ni paginación. Descarga periódica/comparación local de archivos es una estrategia de cliente, no funcionalidad afirmada de la fuente. Cadencia: No hay intervalo fijo documentado/garantizado. Las fechas de modificación del índice evidencian publicaciones variables; el tracker oficial indica que tras publicarse secfixes corregidos su actualización puede tardar menos de 24 h, que no equivale a SLA de secdb. Historial: El proyecto GitHub alpine-secdb está marcado DEPRECATED; instruye usar secdb.alpinelinux.org y señala scripts de generación en GitLab. El sitio ofrece datos actuales por ramas, no se verificó historial/versionado de revisiones en los ficheros publicados. Historial del repo legado no debe tratarse como historial garantizado del feed actual.

**Límites y autenticación:** Endpoints consultados son públicos, sin login ni token; sin paginación en archivos descargables ni límite de tasa/cupo documentado verificado. UNKNOWN para límites operativos específicos, caching y SLA.

**Identidad de producto y versiones:** Datos por distribución/release (p. ej. v3.24, edge), repositorio main/community; cada paquete incluye nombre y secfixes indexados por versión de paquete Alpine (incluye revisión -rN) con IDs CVE y también identificadores ALPINE observados. JSON incluye arquitectura(s), URL base y variables de plantilla apkurl. No es un catálogo universal completo de producto afectado: refleja fixes/backports de paquetes Alpine.

**Licencia y redistribución:** El sitio publica license.txt identificada como Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0). Aplicar esto al CONTENIDO de secdb, no al software cliente o generador. Mantener atribución y enlace/licencia; cambios al material compartido sujetos a ShareAlike. Evaluación legal final REVIEW_REQUIRED si se integra o redistribuye como base de datos adaptada; licencias de herramientas/scripts son independientes y UNKNOWN aquí. Controles: La licencia CC BY-SA 4.0 autoriza reproducir/compartir y crear/compartir adaptaciones con atribución, indicación de cambios y licencia; las adaptaciones compartidas requieren BY-SA 4.0 o compatible. No imponer restricciones adicionales sobre el contenido licenciado. Uso comercial no está prohibido por CC BY-SA 4.0; no implica endoso. Conservar referencia a Alpine/secdb, URI y licencia; confirmar alcance de derechos sobre componentes de terceros antes de redistribución/publicación.

**Valor y límites:** Útil como evidencia de CVE y versión corregida por paquete/repositorio/release, incluyendo backports. No equivale por sí sola a evaluación de explotabilidad, severidad, rango vulnerable formal ni advisory narrativo; deducción de vulnerabilidad anterior al fix requiere lógica de consumidor. El tracker security.alpinelinux.org es componente distinto y declara derivar de CVE, NVD y secfixes; no incluirlo como endpoint de secdb. Cobertura de ramas históricas varía.

### 26. GitHub Advisory Database (GHSA) — advisories de paquetes open source

**Fuente / editor:** GitHub. **Dominio:** Container image and package ecosystem advisories (cadena de suministro). **Prioridad sugerida por la ficha:** high. **Confianza:** high en endpoints/JSON/paginación/licencia declarada; medium en mecanismos prácticos de descarga completa; UNKNOWN en SLA/cadencia y garantías delta.

**URL canónica:** https://github.com/advisories [81] [82] [83] [84] [87] [190] [70]

**Acceso y formatos verificados:** REST: JSON; Accept: application/vnd.github+json; versión API documentada en ejemplo 2026-03-10.; Repositorio: registros individuales en formato OSV JSON; acceso público por interfaz/repositorio Git.; Datos de advisories (CC-BY 4.0 según documentación del repositorio). El software cliente/API GitHub tiene términos separados: REVIEW_REQUIRED para usos concretos. [81] [82] [83] [84]

**Endpoints comprobados:** GET https://api.github.com/advisories — catálogo global REST; público sin autenticación para datos públicos; GET https://api.github.com/advisories/{ghsa_id} — detalle REST por GHSA ID; Repositorio de registros: https://github.com/github/advisory-database/tree/main/advisories; fuente de datos espejo en GitHub, no un endpoint API documentado de descarga completa [81] [82] [83] [84] [87]

**Descarga completa:** API listable por páginas; la documentación no afirma un snapshot/archivo completo descargable ni una garantía de completitud atómica. Repositorio de datos disponible públicamente en https://github.com/github/advisory-database; descarga completa técnica vía clonación/git es posible por ser repositorio, pero procedimiento/garantía de snapshot estable: REVIEW_REQUIRED. No confundir con el bucket completo de OSV, que agrega múltiples fuentes.

**Incremental / cadencia / historial:** API ofrece filtros updated/modified y paginación before/after según documentación; no afirma un cursor de sync durable, orden/retención garantizados ni feed delta independiente: REVIEW_REQUIRED. El repositorio contiene historial Git de revisiones, pero política de consulta incremental no documentada aquí. Cadencia: GitHub declara revisar/curar advisories; cadencia numérica o SLA de publicación no documentado (UNKNOWN). Docker Scout describe su propia base como continuamente actualizada, pero no establece SLA/cadencia de esta fuente. Historial: Repositorio contiene commits/historial y registros OSV individuales; se aceptan cambios vía PR, revisados por equipo de curación. Repositorio se declara espejo de la base de advisories; posible cambio incompatible organizativo documentado. API incluye published_at, updated_at, github_reviewed_at y withdrawn_at.

**Límites y autenticación:** GET global sin auth para público; documentación de fine-grained token no requiere permisos. Límite general REST público 60 solicitudes/hora/IP; autenticado normalmente 5.000/hora, más límites secundarios sujetos a control/cambio. API advisories: per_page máximo 100; paginación Link/cursors before/after. Puede responder 422/429. Detalle exacto del máximo de resultados por consulta: UNKNOWN.

**Identidad de producto y versiones:** GHSA-xxxx-xxxx-xxxx (ID único), CVE opcional, identificadores de ecosistema+nombre de paquete, vulnerable_version_range y first_patched_version; metadatos incluyen severidad, CVSS, CWE, EPSS, estado/tipo/referencias y marcas de tiempo. El registro representa paquetes/ecosistemas soportados, no imágenes OCI/digests, capas, SBOM ni tags de imagen como entidad primaria. Ecosistemas documentados incluyen Composer, Erlang, GitHub Actions, Go, Maven, npm, NuGet, pip, Pub, RubyGems, Rust y Swift.

**Licencia y redistribución:** Contenido del repositorio de advisories declarado CC-BY 4.0; aplicar atribución. No extrapolar esa licencia a API/cliente, marcas, repositorios upstream importados, referencias externas ni contenido de terceros. Para redistribución comercial/publicación del conjunto combinado y tratamiento de contribuciones/licencias de upstream: REVIEW_REQUIRED; política conservadora: no republicar registros íntegros hasta revisión jurídica y cumplimiento CC-BY. Controles: CC-BY 4.0 requiere atribución, enlace a licencia e indicar cambios; evitar sugerir endoso. Contenido upstream puede tener condiciones separadas; GitHub lista múltiples fuentes y registros comunitarios. Confirmar avisos/atribución por registro y compatibilidad antes de redistribuir o vender agregados (REVIEW_REQUIRED). No ejecutar PoCs ni distribuir código de explotación; referencias son metadatos del advisory.

**Valor y límites:** Útil para advisories revisados y curados, rangos de versiones/paquetes y ecosistemas open source. Es una fuente de advisory de paquetes, no un catálogo unitario de vulnerabilidades para imágenes de contenedor; no incluye por sí misma emparejamiento completo paquete→imagen ni metadatos de imagen OCI. La categoría amplia contiene fuentes independientes (OSV, distribuidores Linux, Docker Scout, etc.) con APIs, licencias y condiciones distintas; no inferir que comparten acceso o términos.

### 27. Microsoft MSRC Security Update Guide — Windows Desktop, Server y IoT

**Fuente / editor:** Microsoft Security Response Center (MSRC), Microsoft Corporation. **Dominio:** Ciberseguridad / vulnerabilidades y actualizaciones de seguridad de sistemas operativos Windows. **Prioridad sugerida por la ficha:** high. **Confianza:** Alta para rutas declaradas, anonimato y naturaleza de la API (OpenAPI/repositorio/anuncio Microsoft); media para interpretación del payload y cobertura producto; baja/REVIEW_REQUIRED para licencia específica, límites y garantías de historial/cadencia.

**URL canónica:** https://msrc.microsoft.com/update-guide/ [191] [192] [193] [194] [195] [196] [197] [198]

**Acceso y formatos verificados:** Acceso HTTP GET anónimo; Microsoft anunció retirada de autenticación y requisito de API key en 2021.; CVRF v3 documentado por API; ruta CSAF documentada por OpenAPI.; Swagger declara respuestas de éxito pero no especifica exhaustivamente media types para todos los endpoints; payloads CVRF se sirven como documento estructurado. Formato de payload CSAF: JSON conforme a CSAF según endpoint; validar esquema contra documento obtenido.; La web Security Update Guide es una interfaz HTML; no se presume API basada en ella ni scraping. [191] [192] [193] [194]

**Endpoints comprobados:** GET https://api.msrc.microsoft.com/cvrf/v3.0/updates — resumen/lista de actualizaciones; acepta filtros OData sobre fechas de publicación inicial y actual.; GET https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{id} — documento detallado CVRF; ID con patrón yyyy-mmm, p. ej. 2025-Apr.; GET https://api.msrc.microsoft.com/cvrf/v3.0/csaf/{id} — documento CSAF por ID.; GET https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json — OpenAPI oficial; también enumera endpoint de resúmenes por clave y metadatos OData. [191] [192] [193] [194] [195]

**Descarga completa:** Para un release mensual, el GET a /cvrf/{id} o /csaf/{id} entrega el documento de ese ID completo (respuesta HTTP 200 verificada para CVRF 2025-Apr). No se encontró endpoint oficial para exportación completa en un único fichero de todo el histórico; enumerar summaries y descargar IDs documentados. UNKNOWN si hay garantía de integridad/estabilidad de descarga o límite de tamaño.

**Incremental / cadencia / historial:** El endpoint /updates lista resúmenes y documenta filtrado OData por fecha inicial/actual; usar enlace/ID de actualización para recuperar el documento completo y comparar revisiones. No se verificó feed delta, cursor ni mecanismo oficial de sincronización incremental por cambios de campos; detectar cambios requiere volver a consultar documentos. No inferir scraping. Cadencia: Microsoft publica actualizaciones de seguridad mensuales y documentación de releases fechados; cadencia de servicio exacta/SLA y hora de disponibilidad de API: UNKNOWN. Verificar periódicamente; el contenido de un release puede revisarse fuera de la publicación inicial. Historial: CVRF incluye release ID, estado/versión del documento y fechas; el payload consultado mostró estado Final, versión 1.0, fecha inicial y última actualización. Microsoft documenta que los CVE pueden revisarse y que el registro presenta fecha de última revisión. No se verificó endpoint de historial inmutable o snapshots históricos de cada revisión; conservar copias propias solo tras revisión legal.

**Límites y autenticación:** Sin autenticación/API key según anuncio oficial de 2021. OpenAPI documenta OData filtering; pagina/conteo y opciones OData aparecen en el esquema, pero límites máximos, cuotas, rate limit, retención y garantías operacionales: UNKNOWN. Gestionar errores/reintentos con cautela; no asumir paginación ilimitada.

**Identidad de producto y versiones:** Identificador de release CVRF yyyy-Mmm; CVE IDs identifican vulnerabilidades. Los documentos incluyen afectaciones, productos, versiones/product IDs, severidad/CVSS, remediaciones y estado según disponibilidad. Selección requerida: Windows Desktop, Windows Server y Windows IoT; el catálogo es un ámbito/segmento de una fuente que cubre además otros productos y servicios Microsoft, no un feed exclusivo de esos sistemas. Cobertura/denominaciones exactas cambian por release; filtrar por datos oficiales de producto/versión sin inferir equivalencias.

**Licencia y redistribución:** Conservador: derechos/licencia del CONTENIDO de datos MSRC (CVRF/CSAF, texto y compilaciones) específicos no verificados. Los términos generales de Microsoft reservan derechos y restringen copia/distribución/uso comercial salvo permiso/licencia aplicable; autorización de acceso público al API no equivale a licencia de redistribución. REVIEW_REQUIRED antes de republicar, crear derivados públicos o uso comercial. No confundir licencia del contenido con la del cliente/software PowerShell/API: repositorio de cliente es código separado, publicado bajo licencia indicada en sus archivos; verificar licencia concreta antes de usarlo. Controles: No redistribuir/publicar datasets o contenido sustancial ni habilitar uso comercial sin permiso escrito/licencia específica verificada. Para eventual uso autorizado, conservar atribución a Microsoft MSRC, enlace a fuente y fechas de consulta; estas medidas no sustituyen permiso. La autorización de documentos bajo términos generales se limita con condiciones y no debe extrapolarse a datos/API; REVIEW_REQUIRED para atribución exigida específicamente al API.

**Valor y límites:** Fuente primaria de avisos, CVE, productos/versiones afectados, CVSS, explotación conocida/probabilidad, mitigaciones, workarounds y revisiones para Windows, útil para enriquecimiento y priorización. Alcance del API mayor que Windows; no contiene necesariamente todos los datos de inventario/paquetes binarios ni constituye feed de descarga de parches. Prohibido descargar o ejecutar código/PoC para esta investigación; explotación solo como metadato. Términos específicos de reutilización de datos, rate limits y política de historial quedan sin verificar.

### 28. Apple macOS, iOS, iPadOS security releases

**Fuente / editor:** Apple Inc.. **Dominio:** support.apple.com. **Prioridad sugerida por la ficha:** high. **Confianza:** high for official public index and advisory fields; low/UNKNOWN for machine interface, bulk download, cadence guarantees, revision history and content reuse rights.

**URL canónica:** https://support.apple.com/en-us/100100 [199] [200] [201] [202] [203]

**Acceso y formatos verificados:** Public HTML over HTTPS; readable without authentication.; Advisory pages provide human-readable product/OS version, release date, supported devices, component, impact, remediation description, and CVE-ID where available.; No official machine-readable API, RSS endpoint, schema, or bulk-download endpoint verified; do not infer or scrape an undocumented interface. [199] [200] [201] [202]

**Endpoints comprobados:** https://support.apple.com/en-us/100100 — HTML security-release index; individual security-content advisories link from entries.; https://support.apple.com/en-us/102657 — Background Security Improvements documentation.; https://support.apple.com/guide/deployment/about-software-updates-depc4c80847a/web — deployment/software-update process and release-date details. [199] [200] [201] [202] [203]

**Descarga completa:** UNKNOWN. Index/advisories can be read as public HTML; no complete dataset export or documented full-history download verified. Operating-system installers/updates are separate software distributions and are not the advisory corpus.

**Incremental / cadencia / historial:** No official feed, API, change token, cursor, delta endpoint, or pagination contract verified. Index itself lists recent releases; any polling/parsing would require separate review and is not documented as an integration mechanism. Cadencia: No fixed security-advisory publication cadence promised. Apple states background improvements provide lightweight security releases between software updates; deployment docs describe OS updates as frequently released and upgrades as much less frequent. Historial: Release index provides dated entries and links to individual advisories; individual records include release dates and version identifiers. Revision history, immutable snapshots, correction/change log, and retention guarantees are UNKNOWN.

**Límites y autenticación:** Public documentation needs no login. No documented rate limits, pagination parameters, API authentication, service-level guarantee, or bulk access. HTML index may be lengthy; completeness of historical coverage not guaranteed by retrieved page.

**Identidad de producto y versiones:** Product identifiers are human-readable OS names (macOS, iOS, iPadOS), versions, release dates, supported device models, affected components, and CVE-IDs where possible. Background Security Improvements are versioned relative to base OS with letter suffixes. Build identifiers are not consistently shown in security advisories.

**Licencia y redistribución:** REVIEW_REQUIRED. Apple's software license agreements govern use of Apple software and updates; they do not establish a license to republish advisory text or the security-release dataset. No explicit content/data reuse license or public-domain grant verified. Treat advisory content as copyrighted Apple material; use only limited metadata pending legal review. Controles: REVIEW_REQUIRED for copying/republication/commercial redistribution of Apple advisory prose, tables, or bulk content. Attribution should identify Apple and link to the original advisory; attribution alone does not grant permission. Avoid redistributing installers, update packages, or software. No explicit attribution or redistribution terms for the advisory corpus verified.

**Valor y límites:** High-value primary source for Apple OS security fixes, affected releases/devices, CVE references and Apple-reported exploitation context. This broad record is limited to the public security-release index and linked advisories for macOS, iOS and iPadOS; it does not treat software update delivery/download infrastructure as a verified feed. CVE identifiers and details may be absent; advisories may be revised without a documented revision log.

### 29. Android Security Bulletins (ASB; AOSP security bulletins)

**Fuente / editor:** Google / Android Open Source Project (AOSP). **Dominio:** Sistemas operativos y móviles; vulnerabilidades y parches de seguridad Android. **Prioridad sugerida por la ficha:** high. **Confianza:** alta para índice, cadencia, campos y licencia expresamente documentados; UNKNOWN para interfaces de máquina, descarga masiva, límites y paginación.

**URL canónica:** https://source.android.com/docs/security/bulletin/asb-overview [204] [205] [206] [207] [208]

**Acceso y formatos verificados:** Páginas HTML/documentación web; lectura pública sin autenticación observada.; Tablas renderizadas en HTML con CVE, referencias, tipo, severidad y versiones AOSP.; Enlaces desde boletines a parches públicos de AOSP y externos; no se descargaron parches ni código.; No se documenta JSON, CSV, RSS ni API para ingestión. [204] [205] [206] [207]

**Endpoints comprobados:** https://source.android.com/docs/security/bulletin/asb-overview (índice oficial con lista de boletines disponibles e hipervínculos); https://source.android.com/docs/security/bulletin/2026/2026-10-01 (ejemplo abierto; la ruta del boletín usa año/fecha, no se verifica como endpoint API); https://source.android.com/license (licencias de documentación y otro contenido); No se identificó ni verificó API, feed, endpoint de descarga masiva o exportación estructurada; UNKNOWN para endpoints adicionales. [204] [205] [206] [207] [208]

**Descarga completa:** UNKNOWN: no hay mecanismo oficial verificado para descarga completa/exportación del conjunto; la página ASB overview ofrece un índice enlazado con historial, no se presume que sea dataset descargable.

**Incremental / cadencia / historial:** No se documentan delta, cursor ni API incremental. Como alternativa solo documentada en web, revisar el índice y los boletines enlazados; no inferir scraping automatizado. Cadencia: Mensual; la guía oficial dice primer lunes de cada mes salvo festivo. Ejemplo indica notificación a socios al menos un mes antes de publicación. La guía indica que los parches de plataforma se fusionan en AOSP 24–48 horas después del boletín trimestral (marzo, junio, septiembre, diciembre). Historial: Índice conserva boletines históricos; la página consultada lista historial al menos desde agosto de 2015. Cada boletín puede incluir tabla Versions/Date/Notes: ejemplo octubre 2026 revisiones 1.0 (publicado 5 oct.) y 1.1 (enlaces AOSP añadidos 8 oct.).

**Límites y autenticación:** Acceso público sin login en páginas verificadas. UNKNOWN: límites de tasa, cuotas, paginación API y garantías de disponibilidad/exportación; no se documentó API. El índice contiene múltiples componentes: Android Security Bulletin, upstream Linux kernel fixes, SOC manufacturer fixes, Android Automotive OS Update Bulletin y Android Wear Bulletin; esta ficha cubre solo el ASB Android general.

**Identidad de producto y versiones:** Identificadores: CVE, Android bug IDs con prefijo A-, referencias de proveedores (QC-, M-, N-, B-, U-), niveles de parche YYYY-MM-DD y versiones AOSP afectadas; puede incluir componente/subcomponente, tipo y severidad. Ejemplo enumera versiones AOSP 14, 15, 16, 16-qpr2 y 17. El alcance no equivale a inventario de dispositivos/OEM: productos de fabricantes y boletines Pixel/partner pueden publicarse por separado.

**Licencia y redistribución:** Licencia de contenido separada del software cliente: la página oficial AOSP distingue documentación (incluidos contenidos documentales; Apache License 2.0 salvo excepciones de materiales extraídos) y resto del contenido (CC BY 4.0 salvo excepciones). Aplicar conservadoramente Apache-2.0 a texto documental y CC BY 4.0 al contenido no documental; inspeccionar avisos por página, imagen, parche y contenido enlazado antes de reutilizar. Software/patches enlazados conservan sus propias licencias (AOSP predominantemente Apache-2.0, excepciones como kernel GPLv2); no convertir licencia del texto en licencia del código. No asumir términos CC para páginas externas enlazadas. Controles: La página AOSP permite reutilizar documentación conforme a la licencia específica. Para reutilizar contenido CC BY 4.0 pide atribuir AOSP y enlazar la fuente; proporciona textos recomendados para reproducción o modificación. Marcas/logos no quedan licenciados, elementos señalados pueden tener licencia distinta y contenido enlazado no queda cubierto automáticamente. Uso comercial sujeto a la licencia aplicable; conservar avisos y verificar licencias de cada activo. REVIEW_REQUIRED para una redistribución concreta de tablas, material de terceros o parches.

**Valor y límites:** Fuente primaria y de alto valor para vulnerabilidades/parches Android: niveles de parche, CVE, severidad, tipo, referencias, versiones AOSP y revisiones. Es HTML editorial, heterogénea y no API/dataset; no cubre uniformemente vulnerabilidades específicas de todos los fabricantes. No ejecutar/descargar exploits; referencias se tratan solo como metadata.

### 30. ChromeOS security updates

**Fuente / editor:** Google (ChromeOS team; Chrome Enterprise and Education Help; Chrome Releases blog). **Dominio:** operating_systems. **Prioridad sugerida por la ficha:** high. **Confianza:** high for documented public pages and stated cadence/fields; medium for content licensing disposition; API/bulk-sync claims are limited to what documentation reviewed establishes

**URL canónica:** https://chromereleases.googleblog.com/ [209] [210] [211] [212] [213] [214] [215] [216] [217] [218]

**Acceso y formatos verificados:** Publicly viewable HTML web pages; fetch returns rendered text. No structured API, JSON/XML feed, downloadable dataset, or authentication requirement verified for these records.; Individual blog posts include release text and metadata; exact security details may include CVE, severity, component, reported date, OS/browser version, and third-party fixes. [209] [210] [211] [212]

**Endpoints comprobados:** https://support.google.com/chrome/a/answer/7679408?hl=en&co=CHROME_ENTERPRISE._Product%3DChromeOS — current ChromeOS enterprise release notes; https://support.google.com/chrome/a/answer/10314655?hl=en — previous release notes archive; https://chromereleases.googleblog.com/ — Chrome Releases announcements; individual ChromeOS stable/dev/LTS posts; https://support.google.com/chrome/a/answer/12239814?hl=en — LTS release notes [209] [210] [211] [212] [213]

**Descarga completa:** No official bulk export or complete downloadable archive verified. Previous-release Help page is a browsable archive; blog has an archive UI. Completeness guarantees, stable bulk endpoint, and offline full-dump mechanism UNKNOWN.

**Incremental / cadencia / historial:** No documented API, delta token, cursor, webhook, or incremental-sync contract verified. Human-facing current/previous release pages and blog posts only; do not infer scraping/API access. Any manual monitoring is REVIEW_REQUIRED and must respect applicable site rules. Cadencia: Enterprise notes say ChromeOS updates are published one week before ChromeOS Stable release. Google auto-update policy says platform software is developed/tested every two weeks, not a guarantee that security advisories publish on that cadence. LTS receives frequent security fixes and cumulative feature updates every six months; exact security-fix cadence UNKNOWN. Source reviewed 2026-11-14. Historial: A previous-release notes archive exists and the Chrome Releases blog has dated posts/archive. Google support archive reports a table update date; no revision-history API, immutable snapshots, change log, or retention guarantee verified. Blog examples identify M/ChromeOS OS version and browser version.

**Límites y autenticación:** Public browser access observed without sign-in. No documented API limits, quotas, rate limits, page size, pagination parameters, or authentication contract verified. Archive navigation is UI-based. Admin Console device data/policies are a separate authenticated, privileged product surface and are not part of this public source.

**Identidad de producto y versiones:** Release records can identify channel (Stable/Dev/LTS etc.), milestone (M/Chrome), ChromeOS OS version, browser version, release date, affected product (ChromeOS or ChromeOS Flex), CVE, severity, component, and bug ID. Auto Update policy maps manufacturer device/model to automatic-update end month; this is product-support metadata, not a security-advisory feed. Not all fields occur in every post.

**Licencia y redistribución:** REVIEW_REQUIRED for reuse of the actual Help Center/blog prose, tables, and graphics. Google Developers CC BY 4.0 policy is explicitly scoped to pages carrying its notice and does not establish a license for these Chrome Help/blog pages. Google Terms say Google content may be used as allowed by terms/additional terms and retain IP rights. Factual metadata may be reusable subject to applicable law; preserve source attribution and links; avoid storing/reproducing expressive prose absent verified permission. ChromeOS software/client licenses are separate and do not license update-notes content. Controles: No blanket permission for commercial republication, redistribution, or public mirroring of these source pages verified. Linking to canonical pages and limited factual metadata with attribution is the conservative approach; verbatim/substantial text, logos, images, and bulk mirror require rights review/permission (REVIEW_REQUIRED). Never imply affiliation; do not redistribute OS update payloads under this record.

**Valor y límites:** Useful primary-source metadata for ChromeOS release and security fixes, including some CVE/severity/component details and OS/browser build versions. Broad family spans ChromeOS/Flex channels and enterprise feature notes; this record is limited to official release-note/advisory pages, not update binaries, client updater, device inventory, or vulnerability exploit material. Individual details may be delayed, omitted, or differ by channel/product; not a complete vulnerability database. Source pages were opened and checked; no code/PoCs downloaded or executed.

### 31. FreeBSD Security Advisories

**Fuente / editor:** The FreeBSD Project / FreeBSD Security Officer. **Dominio:** security advisories / operating systems. **Prioridad sugerida por la ficha:** high. **Confianza:** high para índice, formato .asc, campos y archivo publicados, firmado y reglas documentales; medium para accesibilidad/ausencia de autenticación en URLs comprobadas; UNKNOWN para licencia específica de advisories, API, formatos de feed, cuotas y cadencia fija.

**URL canónica:** https://www.freebsd.org/security/advisories/ [219] [220] [221] [222] [223] [224]

**Acceso y formatos verificados:** Índice HTML; aviso individual texto ASCII OpenPGP clear-signed (.asc), firmado con clave PGP del Security Officer. La guía describe campos estándar.; Parches asociados se archivan bajo directorio patches; no forman parte del registro de contenido de avisos y no se obtuvieron.; RSS/Atom/JSON/CSV: UNKNOWN; no asumir/feed o API no documentados en evidencia revisada. [219] [220] [221] [222]

**Endpoints comprobados:** https://www.freebsd.org/security/advisories/ — índice oficial histórico, fecha e ID por aviso.; https://security.FreeBSD.org/advisories/FreeBSD-SA-23:07.bhyve.asc — endpoint .asc de aviso individual verificado; incluye PGP signed-message y menciona revisión más reciente.; https://security.FreeBSD.org/patches/SA-23:07/bhyve.13.2.patch — ruta de parche indicada en el aviso primario (metadata/referencia solamente; no se descargó).; https://security.FreeBSD.org/patches/SA-23:07/bhyve.13.2.patch.asc — firma detached del parche referenciada por el aviso (metadata/referencia solamente). [219] [220] [221] [222] [223]

**Descarga completa:** El índice web enumera avisos publicados con IDs y fechas y muestra historial extenso. Descarga completa en lote/export oficial: UNKNOWN. La documentación confirma archivo de avisos y parches en subdirectorios /advisories y /patches, pero no documenta paquete de descarga integral ni mecanismo de exportación. No se descargó lote ni código.

**Incremental / cadencia / historial:** No se documentan cursor, delta, API, fecha de modificación confiable, ni paginación. Implementación conservadora: volver a consultar índice/URLs del archivo de forma respetuosa; no inferir scraping automatizado/API. El índice observado ordena entradas por fecha descendente; alcance total y mecanismos incrementales UNKNOWN. Cadencia: No hay cadencia fija documentada en páginas oficiales revisadas. Publicación según vulnerabilidades confirmadas/arbitrio del Security Officer; el índice observado muestra fechas y agrupaciones irregulares. Reevaluar regularmente sin afirmar SLA. Historial: Listado histórico público por fechas e identificadores; cada aviso presenta identificador FreeBSD-SA-YY:NN.nombre y el cuerpo declara que latest revision está en URL .asc. Revisión/cambios históricos previos (changelog/versions): UNKNOWN; el ejemplo accesible es una versión firmada. Correcciones de código referencian hash Git o revisión SVN/ramas en cada aviso.

**Límites y autenticación:** Acceso web HTTPS público sin autenticación observada/requerida en endpoints comprobados. Rate limits, cuotas, SLA, límites de descarga y paginación: UNKNOWN. Índice HTML listado lineal; evitar derivar API. Cobertura: avisos de base del sistema para ramas -STABLE y ramas Security; no -CURRENT. Puertos se gestionan por VuXML y Errata Notices son otro conjunto.

**Identidad de producto y versiones:** IDs FreeBSD-SA-YY:NN.componente, Topic, Category, Module, Announced, Affects, Corrected, CVE Name (si existe), referencias y detalles de corrección. Describe FreeBSD releases/branches como stable/14, releng/14.4 y versiones de release con nivel de parche; no todos los avisos necesariamente contienen CVE. Vulnerabilidades de Ports/VuXML y Errata separados.

**Licencia y redistribución:** La página oficial de licencia documental permite redistribución y uso en formas fuente/compilada, con/sin modificación, condicionados a conservar/reproducir copyright, condiciones y disclaimer. Esto es licencia de FreeBSD Documentation; no se verificó que cada aviso publicado sea obra cubierta por ella, ni términos específicos de avisos/patches o material de terceros. Para el texto de advisories aplicar conservadoramente REVIEW_REQUIRED antes de redistribución comercial/publicación masiva; licencia de software cliente separada e irrelevante. Controles: Para documentación FreeBSD la licencia exige preservar aviso, condiciones y disclaimer en fuente; en compilados, reproducirlos en documentación u otros materiales de distribución. Atribuir FreeBSD Project/Security Officer y enlazar fuente; avisos individualmente PGP firmados, mantener firma si se redistribuye el archivo íntegro y no alterar atribución/firma. Derechos/condiciones aplicables específicamente a contenidos de advisory, inclusión de citas extensas, comercialización, republicación masiva y contenido externo: REVIEW_REQUIRED. No asumir que licencia de software FreeBSD cubre automáticamente contenido de advisories.

**Valor y límites:** Fuente primaria de avisos de vulnerabilidad del sistema base FreeBSD, con exposición de releases afectadas/corregidas, CVE cuando existe, recomendaciones de mitigación, fechas y evidencia autenticable por firma. No es feed estructurado/API documentada ni base unificada de vulnerabilidades de ports; diferenciar VuXML y errata. El texto de advisories puede describir explotación/impacto, pero este registro es solo metadata y no descarga/ejecuta PoCs/código. Rutas de parches identificadas solo como referencias, no descargadas.

### 32. RTOS / embedded OS security sources (FreeRTOS, Zephyr, VxWorks, QNX)

**Fuente / editor:** Amazon FreeRTOS; Zephyr Project; Wind River; BlackBerry QNX/BBPSIRT. **Dominio:** Embedded operating systems security advisories. **Prioridad sugerida por la ficha:** high. **Confianza:** medium; endpoint existence/content checked in official pages, but bulk access, legal reuse and some product-specific coverage remain UNKNOWN/REVIEW_REQUIRED

**URL canónica:** https://www.freertos.org/Security/03-Vulnerabilities [225] [226] [227] [228] [229] [230] [231] [232]

**Acceso y formatos verificados:** FreeRTOS: HTML table/list, public; exact downloadable format/API UNKNOWN.; Zephyr: HTML documentation organized by year and CVE, public; no machine-readable feed verified.; Wind River: public HTML notice list and response pages; product-specific notice access may require support login; exact download/feed UNKNOWN.; QNX: reporting page directs to BlackBerry PSIRT advisories/knowledge base; public QNX-specific bulk endpoint UNKNOWN. [225] [226] [227] [228]

**Endpoints comprobados:** FreeRTOS public page: https://www.freertos.org/Security/03-Vulnerabilities; AWS FreeRTOS security updates: https://docs.aws.amazon.com/freertos/latest/security-updates/security-updates.html; Zephyr vulnerability history: https://docs.zephyrproject.org/latest/security/vulnerabilities.html; Wind River notices portal: https://support2.windriver.com/index.php?page=security-notices; Wind River responses: https://www.windriver.com/security/vulnerability-responses; QNX security reporting / advisory referral: https://blackberry.qnx.com/en/developers/security-reporting [225] [226] [227] [228] [229]

**Descarga completa:** UNKNOWN for all components; no documented complete bulk export, archive, or official API verified. Browser-visible pages can be read individually; this does not establish permission or supported scraping/download method.

**Incremental / cadencia / historial:** UNKNOWN; no documented delta endpoint, cursor, webhook, or pagination contract verified. Do not infer scraping/API. Cadencia: FreeRTOS page says table lists updates from last three years, updated Sep 2026; cadence not specified. Zephyr vulnerability page is maintained with newly disclosed/fixed findings; no fixed cadence stated. Wind River portal shows release and last-modified dates per notices, but no general cadence guarantee. QNX advisory cadence UNKNOWN. Historial: Zephyr states its page collects vulnerabilities discovered and fixed in each release, with prior years on separate pages and entries keyed by CVE; page content may be updated after embargo. FreeRTOS public list is limited to last three years, so older history may be unavailable there. Wind River list exposes notice release/last-modified dates; no revision archive contract verified. QNX history/revisions UNKNOWN.

**Límites y autenticación:** No public pagination, rate limits, API authentication, or full-download limits documented for FreeRTOS/Zephyr. Wind River notice portal is accessible publicly, but detailed/customer notices may be restricted; pagination and API limits UNKNOWN. QNX support resources described for registered support-plan customers; advisory search/knowledge-base terms and access limits UNKNOWN. No credentials used.

**Identidad de producto y versiones:** CVE identifiers are explicitly listed by FreeRTOS and Zephyr; Zephyr entries state affected component/fix release or branch. Wind River notices identify product, requirement, release date, modification date, and some CVEs; portal includes multiple Wind River product lines, not VxWorks-only. QNX advisories are handled by BlackBerry PSIRT; product/version identifiers and any QNX-specific public coverage must be verified notice by notice. Exact version coverage completeness UNKNOWN.

**Licencia y redistribución:** REVIEW_REQUIRED. Software licenses do not automatically license advisory/documentation content. No blanket content license, reuse license, or redistribution grant verified for these pages. Conservative default: metadata-only storage (URLs, CVE, title, vendor, product/version identifiers and dates); do not republish full advisory text or redistribute downloaded vendor content absent explicit permission/license review. Controles: Do not assume bulk download, republication, commercial reuse, or public display is permitted. Preserve source URL, publisher attribution, CVE/vendor identifiers and dates for metadata. For full texts, attachments, or derived summaries intended for redistribution/commercial publication, obtain legal/license review and honor any customer login, confidentiality, embargo, or notice restrictions. Never store or redistribute PoCs/exploit code under this catalog record.

**Valor y límites:** Useful first-party vulnerability notices and fixed-version/product context, but this is a grouped research record, not one uniform source. FreeRTOS and Zephyr have public vulnerability lists; Wind River portal aggregates multiple products and is not VxWorks-specific; QNX directs users to BlackBerry PSIRT and may rely on support resources. No common schema, API, complete-download guarantee, sync method, cadence, or content license is verified. Exploit references, if encountered, are metadata only; do not execute/download code or PoCs.

### 33. Siemens ProductCERT Security Advisories (OT/product advisories)

**Fuente / editor:** Siemens ProductCERT / Siemens PSIRT. **Dominio:** Vulnerability intelligence / industrial OT product security. **Prioridad sugerida por la ficha:** high. **Confianza:** high for portal, Atom endpoint, terms and documented fields; medium for synchronization implications; low/UNKNOWN for complete download, CSAF collection mechanics, limits and history completeness

**URL canónica:** https://productcert.siemens.com/ [233] [234] [235] [236] [237] [238] [239]

**Acceso y formatos verificados:** HTML human-readable per-advisory pages; publicly reachable without login in inspected sample.; Atom/XML RSS feed at verified URL; direct response yielded a large feed (reported extracted source length ~2.93 MB).; CSAF machine-readable advisory data is officially advertised and distributed via ROLIE; exact ROLIE collection endpoint and complete feed retrieval semantics REVIEW_REQUIRED. Provider metadata discovery URL is declared by Siemens security.txt.; Advisory PDFs appear in some records/downloads, but completeness/endpoint patterns not established; not included as a guaranteed format.; Mailing list subscription is manual by email to productcert@siemens.com with prescribed subject; not an API. [233] [234] [235] [236]

**Endpoints comprobados:** https://productcert.siemens.com/ (official portal); https://cert-portal.siemens.com/productcert/rss/advisories.atom (official Atom feed; direct response retrieved); https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json (official CSAF discovery URL in Siemens security.txt; underlying metadata/feed URL not independently resolved here); https://cert-portal.siemens.com/productcert/html/ssa-<SSA-ID>.html (per-advisory HTML URL pattern verified via official portal/feed entries); https://www.siemens.com/.well-known/security.txt (official CSAF discovery metadata); https://productcert.siemens.com/terms-of-use/ (content-use terms) [233] [234] [235] [236] [237]

**Descarga completa:** UNKNOWN. The Atom endpoint responds with a substantial feed, but no documented guarantee that it includes all historical records or a complete bulk-download/archive mechanism was found. Individual HTML records are linked from feed. CSAF availability is documented, but full corpus download behavior not verified.

**Incremental / cadencia / historial:** Feed-based update monitoring is supported in principle: portal recommends RSS/CSAF ingestion and sends notifications on newly released or updated records; Atom entries carry SSA IDs, links, updated timestamps and version cues. No documented delta protocol, cursor, pagination contract, deletion/tombstone behavior, or stable incremental-sync guarantees verified. Do not infer API or scraping interface. Cadencia: No fixed publication schedule or polling cadence documented. Siemens describes coordinated, timely disclosure and routine advisory updates; 2023 official announcement reports about 300 new advisories and updates in 2022, not a promised cadence. Feed sample was updated 2026-11-10; review date 2026-11-14. Historial: Advisories include version, publication date, last-update date and current version in the inspected sample; RSS records expose update timestamps. Revisions may update existing SSA records. No complete historical revision/archive or change-log endpoint verified. Official policy version history states v1.0 initial publication 12/11/2026 (date as displayed; anomalous relative to review date and must be treated cautiously).

**Límites y autenticación:** Inspected portal, HTML pages, terms, Atom and security.txt are public and did not require authentication. No documented rate limits, pagination, page-size limits, retention, API auth, or feed polling limits found (UNKNOWN). RSS fetch was large; extraction output truncated, so response was not independently validated as complete. CSAF discovery is through security.txt; exact ROLIE endpoint/collection pagination is REVIEW_REQUIRED.

**Identidad de producto y versiones:** Unique advisory IDs use SSA-######; advisories identify CVE IDs where applicable, products and affected versions, vulnerability descriptions, CVSS scores/vectors, mitigations/remediation and dates. Official policy says these are expected data points in HTML and CSAF. Example inspected page exposes advisory version/current version and last update; schemas/product identifier normalization and coverage for every record UNKNOWN.

**Licencia y redistribución:** Content terms explicitly grant third parties rights to use, redistribute and modify Siemens Security Advisories and Security Bulletins, including commercial use, subject to conditions. Scope is limited to informing the redistributor’s own organization, affiliates, or customers about specific advisories/bulletins; modifications must be technically correct and consistent with Siemens recommendations; redistributed material must link to original authoritative Siemens text. Permission revocable for violations. Other Siemens Terms of Use/IP/export provisions remain applicable. This is a content permission, not a license for client software; no client software is required or assessed. Conservative disposition: permitted only within these stated conditions; seek legal review before general public redistribution, republication as a standalone corpus, or use beyond the specified informing purpose. Controles: Must preserve mandatory link to original Siemens advisory; any modification must be technically correct and aligned with Siemens recommendations. Commercial use is allowed only within purpose limitation (inform own organization, affiliates, or customers) and other Siemens terms; public posting/open republication or unrestricted redistribution is not affirmatively authorized by the special provisions (REVIEW_REQUIRED). Attribute Siemens/original source and preserve authoritative link; no separate attribution wording requirement verified. Content permissions do not license software clients.

**Valor y límites:** High-value primary manufacturer intelligence for Siemens industrial/OT products: validated vulnerability advisories, affected versions, CVEs/CVSS, fixes and mitigations. A broad Siemens portfolio, not an OT-only feed; contains software, services and other product domains. Treat a source record as the Siemens ProductCERT advisory source, not as a guarantee that every advisory is OT-relevant. No API is currently described as available: official policy lists product/vulnerability-query API as in development. Avoid inferring scraping/API, and use documented feeds/pages only. Coverage, bulk history, deltas, pagination and rate limits remain unverified.

### 34. Rockwell Automation PSIRT Security Advisories

**Fuente / editor:** Rockwell Automation, Inc.. **Dominio:** OT / industrial automation product security. **Prioridad sugerida por la ficha:** high. **Confianza:** high for official pages, examples and stated content restrictions; low/unknown for programmatic access, cadence, full-history coverage and sync capabilities

**URL canónica:** https://www.rockwellautomation.com/en-us/trust-center/security-advisories.html [240] [241] [242] [243]

**Acceso y formatos verificados:** HTML advisory index and HTML individual advisories; publicly readable in browser without authentication in checked pages.; No official JSON, XML, RSS/Atom, API, bulk export, or downloadable complete dataset verified.; Index page states users can subscribe to product security alerts; subscription mechanism/format not verified. [240] [241] [242] [243]

**Endpoints comprobados:** https://www.rockwellautomation.com/en-us/trust-center/security-advisories.html — official advisory index/listing (web page); https://www.rockwellautomation.com/en-us/trust-center/security-advisories/advisory.SD1802.html — verified example individual advisory; do not assume this pattern covers all identifiers/locales [240] [241] [242] [243]

**Descarga completa:** UNKNOWN. No official complete archive or bulk download was identified or documented. Individual advisories are available as web pages; do not treat these as authorization to scrape or bulk-download.

**Incremental / cadencia / historial:** UNKNOWN. No documented delta feed, API, cursor, timestamp query, or pagination contract verified. Manual index review is not a documented sync mechanism. Cadencia: UNKNOWN. Rockwell says it publishes advisories for validated vulnerabilities; no fixed publication/update schedule was found. Advisory revisions may update after initial publication. Historial: Individual advisories may contain Revision History rows with revision number, date, and description (verified on SD1802, revision 1.0, 2026-10-23). Completeness, retention and access to superseded versions are UNKNOWN; pages may change without notice.

**Límites y autenticación:** Checked index and example advisory readable without login. Pagination, rate limits, robots/API policy, stable availability, and any authentication differences elsewhere: UNKNOWN. No programmatic endpoint inferred. The vulnerability policy says PSIRT assigns an internal unique tracking number; that internal number is not necessarily public.

**Identidad de producto y versiones:** Advisories can expose Rockwell advisory identifiers (example SD1802), CVE IDs, impact/CVSS/CWE and exploited status where supplied, affected/corrected product or software versions, and catalog numbers. Fields vary or may be blank/not applicable; third-party-component notices can report no confirmed Rockwell product impact. Advisory ID formats are not a substitute for product identifiers.

**Licencia y redistribución:** Conservative: proprietary/copyrighted website content; no open content license verified. Official Terms and Conditions of Access state site material is protected, and copying, reproduction, distribution, republication, downloading, display, posting or transmission is prohibited absent prior written permission, except as expressly stated. Obtain legal review/permission before storing or reusing full advisory text, redistributing, or publishing derived excerpts. This disposition concerns advisory CONTENT, not software/client licensing. Controles: Do not redistribute, republish, mirror, bulk-download, or commercially/publicly publish advisory content without prior written permission or legal confirmation of an applicable exception. Linking to official pages and retaining minimal factual metadata may still require policy/legal review; attribution does not itself grant rights. Preserve source attribution and retrieval/revision date if a permitted use is approved. Rockwell page disclaimers disclaim accuracy/timeliness/completeness warranties.

**Valor y límites:** High-value primary OT-vendor source for Rockwell product advisories and customer mitigations, with product/version/catalog-number and CVE detail where disclosed. A single source record covers the advisory index and linked HTML advisories only; alert subscription is a distinct unverified mechanism. No verified machine-readable feed, complete download, delta sync, pagination, fixed cadence, or guaranteed historical archive. Not a vulnerability-exploitation dataset; retain references as metadata only, do not fetch/execute PoCs.

### 35. Schneider Electric PSIRT / CPCERT Security Notifications

**Fuente / editor:** Schneider Electric SE; Corporate Product CERT (CPCERT). **Dominio:** OT / ICS cybersecurity advisories. **Prioridad sugerida por la ficha:** high. **Confianza:** high en política, páginas oficiales, formatos declarados y términos; media en detalle operacional de portal; UNKNOWN para APIs, límites, cadencia fija y bulk download.

**URL canónica:** https://www.se.com/ww/en/work/support/cybersecurity/security-notifications/ [244] [245] [246] [247] [248]

**Acceso y formatos verificados:** Portal web público, sin autenticación observada; acceso consultivo por página HTML.; Ficha individual declara PDF, JSON y ASC (firma/archivo .json.asc); no se verificaron URL directa ni contenido/validez de cada descarga.; Listados enlazan PDFs y CSAF en algunos casos; no se verificó un endpoint CSAF global ni se asume API, RSS o scraping. [244] [245] [246] [247]

**Endpoints comprobados:** https://www.se.com/ww/en/work/support/cybersecurity/security-notifications/ — portal de notificaciones actuales y listado; https://www.se.com/ww/en/work/support/cybersecurity/security-notifications-archive/ — archivo histórico; https://www.se.com/us/en/download/document/SEVD-2025-070-01/ — ficha de descarga individual oficial; expone PDF, JSON y JSON.asc (rutas de archivo no verificadas) [244] [245] [246] [247] [248]

**Descarga completa:** UNKNOWN como descarga íntegra masiva. El archivo web público presenta registros históricos, pero no se verificó exportación completa o paquete descargable; registros individuales ofrecen formatos según la ficha.

**Incremental / cadencia / historial:** UNKNOWN. No se documentan deltas, cursor, API ni mecanismo incremental en las páginas consultadas. Cadencia: UNKNOWN frecuencia fija. La política dice que normalmente publica avisos para vulnerabilidades reportadas Medium/High/Critical; el tiempo depende de criticidad y otros factores. Historial: Archivo oficial accesible con avisos antiguos (incluye registros al menos desde 2011 en el contenido observado). Avisos individuales pueden llevar versiones, por ejemplo SEVD-2025-070-01 v1.0; no hay revisión completa/diff machine-readable verificado. Política documenta revisiones 1.0 (2019) a 5.0 (2025-11-20).

**Límites y autenticación:** Sin autenticación visible para consultar portal y archivo. Límites de tasa, paginación/API, cuota y condiciones automatizadas: UNKNOWN; no inferir. El portal puede cambiar contenido sin aviso según términos.

**Identidad de producto y versiones:** Identificadores observados: SEVD-YYYY-NNN-NN para notificaciones y SESB para boletines; CVE cuando aplica, CWE y CVSS cuando corresponde. Avisos publican productos/modelos/versiones afectados, remediaciones y mitigaciones según aplique. Ejemplo oficial: SEVD-2025-070-01, EcoStruxure Panel Server, ficha v1.0, release 2025-03-11.

**Licencia y redistribución:** Conservador: contenido web protegido por copyright; términos permiten únicamente consulta y prohíben reproducir contenido salvo uso personal/no comercial sin permiso escrito. Licencia abierta de datos: UNKNOWN; no reutilizar contenido en base redistribuible/publicación/comercial sin autorización escrita. Esto se refiere al CONTENIDO, no al software cliente. Controles: No redistribuir, republicar, comercializar ni incorporar sustancialmente avisos sin permiso escrito confirmado; permitir solo enlaces/identificadores y metadatos mínimos sujetos a revisión legal. Atribuir Schneider Electric y enlazar fuente primaria; atribución no sustituye permiso. No hay licencia específica de redistribución de avisos verificada.

**Valor y límites:** Fuente primaria de avisos del fabricante OT, con vulnerabilidades, productos/versiones y acciones; registro de alcance amplio (incluye OT, software y otros productos Schneider/APC). Separar componentes o limitar a una ficha de fuente: no es exclusivamente OT. No hay API, descarga completa, sincronización incremental ni términos de reutilización abiertos verificados.

### 36. ABB Cyber security alerts and notifications (incl. OT/product advisories)

**Fuente / editor:** ABB. **Dominio:** abb.com. **Prioridad sugerida por la ficha:** high. **Confianza:** medium; official portal and sample PDF verified, but CSAF target URL, feed behavior, and content reuse terms remain unverified

**URL canónica:** https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications [249] [250] [251] [252]

**Acceso y formatos verificados:** Public web portal with latest/archived notice listings; ABB offers email notifications for newly published advisories (subscription flow details UNKNOWN).; Portal labels a Security Advisory CSAF feed; individual rows expose CSAF download links. CSAF payload extension/content type and complete feed URL: REVIEW_REQUIRED.; Individual PDF advisories are linked through ABB Search library Download.aspx and publicly viewable/downloadable; PDF confirmed on sample endpoint.; No public API, scraping interface, or other machine endpoint verified; do not infer one. [249] [250] [251] [252]

**Endpoints comprobados:** https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications (official portal; verified page includes Latest, Archived, email alerts and feeds); https://search.abb.com/library/Download.aspx?DocumentID=7PAA025438&LanguageCode=en&DocumentPartId=&Action=Launch (verified direct PDF document launch endpoint for advisory ID 7PAA025438); Exact machine-readable CSAF feed URL: UNKNOWN; portal labels a ‘Security Advisory CSAF feed’ and ‘CSAF feed’ link, but destination not verified from extracted page content. [249] [250] [251] [252]

**Descarga completa:** Individual linked PDFs and CSAF artifacts are offered per advisory. Bulk/full-corpus download or export mechanism is UNKNOWN; do not treat the feed label as proof of a complete archive download. Sample PDF endpoint resolves to advisory PDF content.

**Incremental / cadencia / historial:** Portal offers a CSAF feed and email notifications for newly published advisories, suggesting update notification/feed consumption; exact feed URL, cursor/delta semantics, deletions, ordering and guarantees are UNKNOWN. No pagination or delta contract verified. Cadencia: No fixed publication schedule or SLA for advisory updates documented on checked source pages; publication occurs when ABB publishes notices. Cadence UNKNOWN. Historial: Portal separates Latest and Archived. Listing exposes last-update date, title, products, CVSS, revision (PDF/CSAF), ABB document ID, and download links. Historical entries include explicit updated dates; examples show revisions (e.g. sample 7PAA025438 listed A/1). Retention/completeness and immutable revision history are not guaranteed by reviewed documentation (UNKNOWN).

**Límites y autenticación:** Portal and sample PDF were publicly accessible without login during review. Authentication requirements for feed/subscription and all individual documents: UNKNOWN. Rate limits, pagination, page size, retention, request limits and feed completeness: UNKNOWN. No limits or API contract documented/verified.

**Identidad de producto y versiones:** Portal rows provide ABB advisory/document IDs (examples 7PAA025438 and 9AKK108473A3188), title, product(s), CVSS score, revision; advisory documents may include affected product/version detail. CSAF offers a labeled download link. Exact CSAF fields/schema and uniform presence of CVE/CWE/CPE/product-version identifiers are REVIEW_REQUIRED; inspect each advisory. The sample entry identifies My Control System 26.5 and document ID 7PAA025438.

**Licencia y redistribución:** REVIEW_REQUIRED. ABB portal/PDF/CSAF content license or explicit permission for republication, redistribution, commercial use, or derivative database publication was not found in reviewed official pages. Treat content as copyrighted, all rights reserved/permission required unless ABB terms for the specific content establish otherwise. Separate from software/client licensing: no client software is required or assessed; no software license grant can be inferred from publication of advisories or CSAF. Controles: Do not redistribute or republish full advisory text, PDFs, or CSAF data (including commercially) without explicit ABB permission or verified applicable license. Conservative catalog policy: store source URLs, retrieval timestamps, identifiers and minimal factual metadata; link to ABB-hosted originals; no mirroring, bulk republication or derivative content dataset until legal review. Attribution should identify ABB and link the original; attribution alone is not permission.

**Valor y límites:** High-value primary manufacturer source for ABB OT/industrial and broader product security notices, including B&R product notices surfaced by ABB. Group scope is broader than OT (includes consumer/building/other products); filter products per use case rather than treating all notices as OT. Portal supports latest/archive discovery, product/CVSS/revision/ID metadata, PDF and labeled CSAF links. Bulk retrieval, exact feed endpoint/protocol, update guarantees, and reuse rights remain unverified.

### 37. Honeywell PSIRT / Cyber Security Notifications

**Fuente / editor:** Honeywell International Inc.. **Dominio:** automation.honeywell.com. **Prioridad sugerida por la ficha:** high. **Confianza:** media: páginas oficiales verificadas directamente; acceso y ejemplos de listado confirmados. Licencia, exhaustividad, formatos descargables y comportamiento de sincronización no confirmados.

**URL canónica:** https://automation.honeywell.com/us/en/support/productivity-solutions/cyber-security-notifications [253] [254] [255]

**Acceso y formatos verificados:** Portal HTML público muestra lista de notificaciones con título/fecha/revisión; algunos documentos parecen enlazados desde la página, pero URLs y formatos de descarga no verificadas aquí (UNKNOWN).; No se verificó feed/API, exportación estructurada ni endpoint de índice distinto del portal. No asumir scraping/API. [253] [254] [255]

**Endpoints comprobados:** https://automation.honeywell.com/us/en/support/productivity-solutions/cyber-security-notifications — portal oficial de avisos Cyber Security Notifications; verificado en navegador de extracción; https://www.honeywell.com/us/en/legal/product-security — página oficial de proceso PSIRT y disclosure [253] [254] [255]

**Descarga completa:** UNKNOWN. No se verificó mecanismo de descarga completa ni descarga directa de documentos/archivo consolidado; el contenido HTML del portal lista avisos, no se acredita que sea conjunto completo.

**Incremental / cadencia / historial:** UNKNOWN. No se documenta feed, delta, cursor, fecha de modificación consultable ni mecanismo de sincronización incremental. Cadencia: UNKNOWN. La página describe comunicaciones de PSIRT y publicación usual tras disponer de parche o workaround; no fija periodicidad ni SLA de publicación. Historial: El listado incluye elementos fechados y, explícitamente, Security Bulletin Apache Log4j Rev 3 (actualizado 22-dic-2021) y avisos con revisiones/fechas; alcance y retención completa del histórico UNKNOWN.

**Límites y autenticación:** La página resulta públicamente accesible sin login en la comprobación; el portal indica limitación por país/product availability en su interfaz. No se encontraron límites de tasa, paginación, autenticación requerida para avisos ni cobertura geográfica formal documentada (UNKNOWN).

**Identidad de producto y versiones:** Los avisos visibles identifican productos/modelos (p. ej., PM23/PM43, Voice Console), CVE cuando aplica, número de aviso y revisión/fecha. La política PSIRT indica uso de CVSS v3.1 y que avisos/CVE records pueden contener CVE ID, descripción y referencias. Cobertura uniforme de versiones/builds y esquema de datos: UNKNOWN.

**Licencia y redistribución:** REVIEW_REQUIRED. Términos/licencia del contenido de avisos no se verificaron. No interpretar la disponibilidad pública como licencia de reutilización. Política de producto-security es proceso de divulgación, no licencia de contenido ni permiso de redistribución. Mantener solo metadatos/enlaces hasta revisión legal. Controles: No se verificó autorización para republicación, redistribución, uso comercial o publicación de copias de avisos. Atribuir a Honeywell y enlazar la fuente primaria; no redistribuir documentos/contenido completo sin permiso/licencia confirmada. Separar los términos del contenido de cualquier software/cliente (no se identificó ni evaluó cliente).

**Valor y límites:** Fuente primaria de notificaciones Honeywell útil para metadatos de vulnerabilidad OT/industrial y guía de mitigación. El portal consultado corresponde a Productivity Solutions y no demuestra cobertura de todo el portafolio Honeywell/OT; PSIRT cubre ofertas amplias, con comunicaciones por varios canales. Honeywell dice que habitualmente publica tras parche/workaround y que no distribuye exploits/PoC para vulnerabilidades identificadas. No ejecutar/descargar código; limitar referencias de explotación a metadata.

### 38. Emerson cybersecurity advisories (OT/product security)

**Fuente / editor:** Emerson Electric Co.. **Dominio:** emerson.com; emerson-css.my.site.com. **Prioridad sugerida por la ficha:** high. **Confianza:** medium; official source pages and a representative PDF checked, but access completeness, licensing, bulk-download and synchronization contract remain unverified

**URL canónica:** https://www.emerson.com/en/corporate/trust-center [256] [257] [258] [259] [260] [261]

**Acceso y formatos verificados:** HTML listing/article (Customer Center); PDF notifications (direct public Emerson-hosted URLs verified for examples); Trust Center announces subscription for updates; some brand notification areas require login (e.g. Ovation); access varies by component/product [256] [257] [258] [259]

**Endpoints comprobados:** https://www.emerson.com/en/corporate/trust-center (official central Trust Center; security advisories and brand-level notifications); https://emerson-css.my.site.com/communities/ArticleDetails?urlName=Cybersecurity-Advisories (publicly readable Emerson Customer Center article listing; Hardware, Software); https://www.emerson.com/is/content/emerson/en/measurement-instrumentation/marketing/products/measurement-instrumentation/documents/emr.rmt20004.rev3.pdf (example downloadable product notification PDF); https://www.emerson.com/documents/automation/security-notification-cyber-security-notification-hcc-embedded-interniche-tcp-ip-stack-vulnerability-en-7831500.pdf (official notification PDF URL; full content not verified by extraction); https://www.emerson.com/is/content/emerson/en/final-control/flow-controls/documents/security-notification-emerson-cyber-security-notification-valvelink.pdf (official notification PDF URL, indexed as July 2025 example); https://www.emerson.com/en/corporate/coordinated-vulnerability-disclosure-policy (official disclosure policy) [256] [257] [258] [259] [260]

**Descarga completa:** UNKNOWN for a complete corpus/export. Individual linked PDF notifications can be downloaded directly; one example was retrieved and read in full. No documented bulk archive or complete download mechanism verified.

**Incremental / cadencia / historial:** UNKNOWN; no documented API, RSS/feed, delta token, or change endpoint verified. Do not infer scraping/API. Official policy says customers can subscribe for updates; subscription protocol and payload are undocumented here. Cadencia: No fixed publication cadence documented. Official CVD policy (revised 2026-09-03) says advisories are published when a confirmed vulnerability requires action or broad awareness; time-critical customer notifications may be ad hoc. Historial: Customer Center listing reports Created/Last Published Date 2026-10-13 and shows dated entries including 2015–2026, with document identifiers; example PDF EMR.RMT20004 revision 3 dated 2021-01-25. No version-history endpoint, immutable snapshot guarantee, or complete historical coverage verified; policy states Emerson may update notifications at any time.

**Límites y autenticación:** Public HTML listing was readable without sign-in in this check. Trust Center says some notification sections require login (Ovation explicitly); access is product/brand dependent. Pagination, rate limits, API auth, and full-corpus access: UNKNOWN. Do not assume every advisory/download is public.

**Identidad de producto y versiones:** Listing uses identifiers such as EMR-MAS-SA-2026-0002, EMR-MAS-SA-2026-0001, EMR-MAS-SA-2024-0001, EMR-MAS-SA-2022-0014/0015, EMR15-12; example PDF uses EMR.RMT20004 revision 3 and identifies Rosemount Transmitter Interface Software (all versions) plus SKUs. CVD policy says advisories include affected versions, vulnerability descriptions, CVSS scores, impacts, and remediation; exact fields vary by notice. CVE is used in example. Product families in central Trust Center include AspenTech, Guardian, MySoftware, NI, Ovation, PACSystems/Movicon; this is a broad, multi-brand collection, not a single uniform dataset.

**Licencia y redistribución:** REVIEW_REQUIRED. No explicit content license or permission to bulk copy/reuse found in reviewed official pages/documents. Individual notice example carries Emerson copyright and an as-is/no-warranty disclaimer; that disclaimer is not a content reuse license. Conservatively retain metadata and source links only until rights review; do not republish full notice text/PDFs as a corpus. Controles: Commercial reuse, republication, mirroring, and redistribution permission: UNKNOWN / REVIEW_REQUIRED. Attribution should name Emerson and retain the original advisory ID, revision/date, and source URL where metadata is used; attribution alone does not grant rights. Separate content rights from any client software terms (no client software is required/identified for this source). Obtain permission/legal review before redistributing documents or publishing substantial copied text.

**Valor y límites:** High-value primary manufacturer source for Emerson product vulnerability notices, mitigations, product/version scope, CVEs/CVSS and acknowledgments per official policy. One public Customer Center list is available, but centralized Trust Center groups multiple brands, some sections require login, listing coverage/download completeness is unverified, formats and schemas are heterogeneous, and no supported API/delta/pagination contract was found. Keep this record scoped to Emerson source family; separate brand sources if implementation requires uniform access. Exploitation details are not collected; metadata only.

### 39. Yokogawa Security Advisory Reports (YSAR)

**Fuente / editor:** Yokogawa Group / Yokogawa PSIRT. **Dominio:** yokogawa.com. **Prioridad sugerida por la ficha:** high. **Confianza:** high para política, lista y restricciones expresas en los términos consultados; media para alcance/completitud del archivo, baja/UNKNOWN para endpoint bulk/API, sincronización y cadencia fija.

**URL canónica:** https://www.yokogawa.com/us/library/resources/white-papers/yokogawa-security-advisory-report-list/ [262] [263] [264] [265] [266] [267]

**Acceso y formatos verificados:** Índice HTML oficial y documentos individuales en PDF; solo se verificaron estos formatos.; Acceso web público al índice y al PDF enlazado de muestra; autenticación para esos recursos: no indicada en documentación consultada.; No se verificaron JSON, XML, CSV, RSS, CSAF, API, paquete bulk, sitemap dedicado ni mecanismo de extracción/scraping autorizado. [262] [263] [264] [265]

**Endpoints comprobados:** https://www.yokogawa.com/us/library/resources/white-papers/yokogawa-security-advisory-report-list/ — página oficial con listado cronológico visible, no API verificada.; https://web-material3.yokogawa.com/1/39281/files/YSAR-26-0002-E.pdf — URL directa PDF de un YSAR oficial, verificada en resultados oficiales de Yokogawa; no inferir patrón general de URL.; https://contact.yokogawa.com/cs/gw?c-id=000983 — formulario para reportar vulnerabilidades; no es feed ni endpoint de descarga.; https://www.yokogawa.com/us/terms/ — términos del sitio de Yokogawa America (aplicabilidad jurídica fuera de su ámbito regional: REVIEW_REQUIRED). [262] [263] [264] [265] [266]

**Descarga completa:** UNKNOWN como descarga completa del corpus. Se verificó el acceso directo a un PDF individual, no la totalidad del archivo ni descarga masiva. La página de lista presenta años 2014–2026, pero su vista actual muestra pocas entradas y años sin avisos; no acredita completitud histórica.

**Incremental / cadencia / historial:** UNKNOWN. No documentados delta, cursor, paginación, fechas de corte, feed, API ni mecanismo incremental. No inferir scraping del HTML ni patrones de URL de PDFs. Cadencia: UNKNOWN / no hay calendario periódico documentado. La política indica divulgación generalmente cuando las remediaciones están preparadas; puede haber publicación previa si se observa explotación activa o se requiere notificación urgente. Esto describe el momento por caso, no una cadencia fija. Historial: La lista muestra notas de actualización para algunos avisos (p. ej., YSAR-25-0001, actualización 26-may-2025) y referencias fechadas hasta 2017; años vacíos y visibilidad incompleta impiden afirmar archivo exhaustivo. La política tiene historial propio: establecida 20-nov-2018; sección CVE añadida 25-oct-2023; publicación revisada 6-ago-2026. Los avisos individuales podrían revisarse; no se verificó changelog estructurado/versionado.

**Límites y autenticación:** No se documentan límites de solicitud, cuotas, paginación ni autenticación para consumir avisos. Acceso público observado a páginas/archivo individual; canales de notificación a clientes también dependen de acuerdos de mantenimiento o soporte. Portal protegido mencionado en términos generales, no identificado como requisito para YSAR. No ejecutar automatización ni asumir permiso de recolección masiva.

**Identidad de producto y versiones:** La política dice que los YSAR típicamente incluyen descripción, productos y versiones afectados, CVE ID, severidad CVSS, medidas correctivas/mitigación, reconocimiento (con consentimiento) y contacto. Yokogawa es CNA para vulnerabilidades de sus productos desde 24-oct-2023 (hora de EE. UU.). Formato del identificador observable: YSAR-YY-NNNN; no se afirma que aplique universalmente. Campos/cobertura exactos dependen del informe; extraer y validar a nivel de aviso. No se descargó/ejecutó código ni PoC.

**Licencia y redistribución:** Conservador: contenido protegido, licencia de datos abierta no verificada. Los términos de Yokogawa America prohíben, salvo autorización escrita previa o excepción legal, duplicar, transmitir, vender, publicar o utilizar comercialmente la información, y limitan extracción automatizada/minería de datos. Tratar ingestión, almacenamiento de copias y redistribución como REVIEW_REQUIRED; solicitar permiso escrito. Los términos regionales se deben comprobar para el despliegue jurisdiccional pertinente. Licencia del software cliente: no aplicable; esto trata el CONTENIDO YSAR/sitio, no el software Yokogawa. Controles: No republicar PDFs, texto sustancial ni colección derivada, ni vender o explotar comercialmente, sin autorización escrita/validación legal. Para uso permitido, preservar atribución y avisos de propiedad; la política permite reconocimiento del informante solo con su consentimiento. Preferir enlace al original oficial y metadatos mínimos, sujeto a revisión de términos. Términos también restringen data mining/robots y recopilación/extracción; no asumir que la disponibilidad pública implica derecho de redistribución. REVIEW_REQUIRED.

**Valor y límites:** Fuente primaria del fabricante OT, valiosa para identificación y remediación de productos Yokogawa; política define campos típicos y divulgación CVE como CNA. Ficha deliberadamente limitada al índice/listado público de YSAR y documentos individuales vinculados: no combina CISA/NVD/JPCERT ni toda la inteligencia Yokogawa. El HTML visible parece incompleto en años recientes/antiguos; sin API, bulk, deltas, cadencia fija o licencia abierta verificadas. Descargas solo metadatos/documentos cuya autorización y términos de uso se hayan revisado.

### 40. Mitsubishi Electric Product Security Vulnerability Information

**Fuente / editor:** Mitsubishi Electric Corporation (PSIRT). **Dominio:** mitsubishielectric.com. **Prioridad sugerida por la ficha:** high. **Confianza:** high for official URLs, published-list content, CNA and policy statements; low/UNKNOWN for RSS endpoint, machine access, cadence guarantees and reuse rights

**URL canónica:** https://www.mitsubishielectric.com/psirt/vulnerability/index.html [268] [269] [270] [271] [272] [273]

**Acceso y formatos verificados:** Public HTML landing/listing and annual sections; no authentication observed; Individual English-language advisory PDF verified by URL; other languages/forms UNKNOWN; FA-specific page presents tabular/list-style information and links to advisories and ICSA references; No API, machine-readable export, or structured feed endpoint verified; do not infer one [268] [269] [270] [271]

**Endpoints comprobados:** https://www.mitsubishielectric.com/psirt/vulnerability/index.html (landing page; explicitly warns RSS service may stop/change); https://www.mitsubishielectric.com/psirt/vulnerability/all.html (annual public advisory listing); https://www.mitsubishielectric.com/psirt/vulnerability/pdf/2026-006_en.pdf (official PDF; example advisory); https://www.mitsubishielectric.com/fa/about-us/security/vulnerability/index.html (separate FA-focused advisory/status listing; may lag PSIRT and includes third-party ICSA references); RSS endpoint: UNKNOWN (landing page mentions RSS but extraction did not expose its URL); Bulk/download/API endpoint: UNKNOWN [268] [269] [270] [271] [272]

**Descarga completa:** Individual advisory PDF accessible as a public URL; verified official PDF example 2026-006_en.pdf. No complete corpus archive/bulk download verified; full download of all records UNKNOWN.

**Incremental / cadencia / historial:** No documented delta protocol, cursor, stable feed URL or pagination parameters verified. Annual listing provides dates and [Update] labels; manual checking may detect changes but is not a documented sync mechanism. RSS availability/endpoint UNKNOWN; publisher cautions service is not guaranteed and URL may change. Cadencia: No fixed publication cadence or SLA for advisories documented. Items are posted as vulnerabilities are disclosed; FA listing notes possible lag relative to Mitsubishi site when third-party ICSA links are posted. Historial: Annual listing exposes entries by year, with [Update] markings. FA listing includes release/update dates and update-history entries for some notices, demonstrating revisions. Immutable revision/archive guarantee UNKNOWN.

**Límites y autenticación:** Public pages/PDFs accessible without authentication in checked examples. No rate limits, pagination parameters, page-size limits, or access restrictions documented/verified. Annual list may be lengthy; no guarantee of completeness beyond published page. RSS service is explicitly not guaranteed and may stop/change, with maintenance suspensions possible.

**Identidad de producto y versiones:** Advisories include CVE IDs and product names, affected product/version ranges, remediation/mitigation details; verified in FA listing and official advisory materials. PSIRT says it is a CNA and assigns CVE IDs within agreed scope. Exact fields vary by advisory; not a normalized dataset.

**Licencia y redistribución:** REVIEW_REQUIRED. No explicit license/terms granting reuse of advisory text or data located in reviewed primary pages. Treat advisory content as copyrighted and retain conservatively; no assumption of open data or software license. Controles: REVIEW_REQUIRED before republishing full advisory text/PDFs, commercial redistribution, or public mirrors. The reviewed disclosure policy describes vulnerability publication but grants no redistribution/commercial-use license. Prefer linking to canonical Mitsubishi Electric notices; confirm permissions and attribution requirements with publisher/legal counsel.

**Valor y límites:** Primary manufacturer source, timely product-specific details and revisions relevant to OT/FA; broad corporate scope also includes consumer products and software. FA page is a distinct supplementary listing and may lag. HTML/PDF-focused, no verified structured API or bulk corpus; update cadence, content licensing and redistribution rights unresolved.

### 41. OMRON Industrial Automation Vulnerability Advisories

**Fuente / editor:** OMRON Corporation / OMRON Product Security Incident Response Team (PSIRT). **Dominio:** industrial cybersecurity / OT product vulnerability advisories. **Prioridad sugerida por la ficha:** high. **Confianza:** medium: official policy and official regional/product pages verified; exact global advisory URL and feed endpoint unresolved.

**URL canónica:** https://www.omron-ap.com/vulnerability-advisory/ [274] [275] [276] [277] [278] [279]

**Acceso y formatos verificados:** HTML public pages confirmed; access did not require authentication in reviewed pages.; Robotics advisories page advertises RSS; exact feed endpoint and format are UNKNOWN.; Individual advisory attachments/download formats: UNKNOWN. No machine-readable API or general feed verified.; No product advisory page/API endpoint inferred from site links. [274] [275] [276] [277]

**Endpoints comprobados:** https://www.omron-ap.com/vulnerability-advisory/ (official regional landing page; directs users to global Industrial Automation advisory page, but extraction did not expose target href: exact destination UNKNOWN); https://industrial.omron.eu/en/services-support/support/vulnerability-advisory (official regional information page; describes notices since 2022 and links onward, exact global destination UNKNOWN); https://robotics.omron.com/vulnerability-advisory/ (separate OMRON Robotics advisory page, includes RSS subscription link; exact RSS URL UNKNOWN); https://www.omron.com/global/en/inquiry/vulnerability_disclosure_policy/ (official disclosure policy); https://automation.omron.com/en/us/about-omron-automation/cybersecurity (official US automation portal, points to global industrial advisories; exact target UNKNOWN) [274] [275] [276] [277] [278]

**Descarga completa:** UNKNOWN; no bulk download or complete archive mechanism verified. Reviewed pages expose landing/table-style advisory information and onward individual-detail links; no downloadable complete corpus documented.

**Incremental / cadencia / historial:** UNKNOWN for Industrial Automation advisories. The separate Robotics page states RSS supports tracking new and updated advisories, but exact RSS URL, item fields, retention, and behavior are UNKNOWN; do not treat it as a feed for all Omron OT products. Cadencia: No fixed publication interval verified. Official Europe page says OMRON has published official vulnerability notices since 2022. Disclosure timing is coordinated with stakeholders after remediation/workaround readiness; no cadence/SLA for publication or updates specified. Historial: Official policy says advisory includes publication and update dates. Robotics page displays a Last Updated value for a listed advisory. Archive depth, revision history format, stable revision identifiers, and historic availability are UNKNOWN.

**Límites y autenticación:** Reviewed pages are publicly accessible without login. No API, rate limits, pagination, query parameters, quotas, or authentication scheme for accessing advisories verified. Robotics page's RSS link target not exposed by text extraction; UNKNOWN. Cookie banner on AP website is not evidence of access restrictions to advisory content.

**Identidad de producto y versiones:** Official policy specifies intended advisory data: vulnerability summary; affected products/services with name, model, type number, version and other identifiers; impact; CVE ID; severity; remediation including fixed versions/workarounds/mitigations; publication/update dates. OMRON states it is a CNA authorized to assign CVE IDs for its own products/services. Actual completeness varies and should be checked per notice. Robotics example identifies ORS-SA-2026-001, CVE-2026-109618 and CVE-2026-109619, product families and CVSS severity/score.

**Licencia y redistribución:** REVIEW_REQUIRED. No license or reuse terms for advisory CONTENT were verified. Do not assume permission to reproduce, redistribute, republish, or use commercially. This is distinct from any software/client license; no client software was identified or assessed. The disclosure policy's copyright warning specifically concerns communications between OMRON and reporters, not an explicit blanket content license for published advisories. Controles: Conservative default: link to canonical OMRON notices and retain source attribution; do not republish or commercially redistribute advisory text/attachments until rights-holder terms or legal review confirms permission. OMRON policy requests prior permission before reproducing, publishing, or reusing its communications with reporters; applicability to publicly posted advisory content is not explicitly resolved. Respect advisory-specific notices and third-party rights.

**Valor y límites:** Primary manufacturer notices and remediation guidance for OMRON products/software/firmware/systems; policy specifies valuable CVE, severity, affected version, impact and fix/mitigation fields. This record covers the broad Industrial Automation advisory source only. Omron Robotics maintains a separate advisory page and advertised RSS; regional landing pages may only redirect. Do not merge Robotics into a presumed global feed. Exact global target href, comprehensive archive, content license, feed scope/URL and machine access details remain unverified; no scraping/API is inferred.

### 42. Beckhoff Security Advisories

**Fuente / editor:** Beckhoff Automation GmbH & Co. KG. **Dominio:** beckhoff.com. **Prioridad sugerida por la ficha:** high. **Confianza:** alta para índice HTML, RSS 2.0, PDFs públicos, historial visible y declaración de CSAF; media para capacidad de sincronización RSS; baja/UNKNOWN para endpoint CSAF, completitud del archivo y derechos de redistribución.

**URL canónica:** https://www.beckhoff.com/secinfo [280] [281] [282] [283] [284] [285]

**Acceso y formatos verificados:** Índice web HTML con tabla de identificador, título, versión, idioma y descarga; acceso web público sin autenticación observada.; RSS 2.0 público; incluye título, descripción HTML, URL de PDF, guid opaco, fecha/hora y avisos nuevos/actualizaciones. Canal declara ttl 60 minutos; no equivale a SLA de publicación.; Advisories descargables como documentos PDF individuales.; Beckhoff confirma además publicación machine-readable CSAF; endpoint, feed/discovery y acceso concreto UNKNOWN; no inferir estructura de API o scraping. [280] [281] [282] [283]

**Endpoints comprobados:** https://www.beckhoff.com/secinfo (página oficial de índice; advisory PDFs enlazados individualmente); https://www.beckhoff.com/english/rss/beckhoff-ipc-security-rss-feed.xml (RSS 2.0; enlace self declarado en XML: https://www.beckhoff.com/en-en/company/news/rss-feeds/rss-ipc-security/beckhoff_ipc_security_rss_feed.xml); https://download.beckhoff.com/download/document/product-security/Advisories/advisory-2025-001.pdf (PDF oficial de ejemplo); https://certvde.com/en/advisories/vendor/beckhoff/ (publicación agrupada externa, componente distinguido) [280] [281] [282] [283] [284]

**Descarga completa:** Descarga completa verificable en el sentido de documentos PDF individuales enlazados desde el índice y de un XML RSS accesible; no se verificó descarga integral del corpus mediante paquete/exportación. El índice presenta advisories desde 2014 hasta 2026 en la revisión; no prueba completitud histórica absoluta. CSAF: UNKNOWN endpoint/descarga completa.

**Incremental / cadencia / historial:** RSS permite detectar elementos publicados y revisiones: se observó advisory 2021-001 como nuevo y luego actualizado (versión 1.2), y 2020-003 como actualizado. No se documentan cursor, delta token, checkpoint, API ni garantía de retención/orden; su uso como sincronización incremental se limita a sondeo RSS y comparación local. CSAF incremental UNKNOWN. Cadencia: No se documenta cadencia fija de publicación de advisories. RSS declara ttl=60 minutos (caché/sondeo sugerido, no frecuencia de publicación); publicaciones observadas son event-driven. Historial: Índice incluye advisories numerados desde 2014, con versiones de documento; en observación aparecen 2021-001 v1.2, 2020-003 v1.1 y revisiones de otros años. RSS conserva múltiples entradas new/updated, pero no se garantiza archivo completo ni retención. Advisory PDF se reemplaza/enlaza por ID; historial de revisiones CSAF/archivado UNKNOWN.

**Límites y autenticación:** No se observó autenticación para índice, RSS ni PDF de muestra. API: UNKNOWN/no documentada. Paginación y límites HTTP/RSS: UNKNOWN; feed muestra entradas históricas pero no se verificó cobertura total o retención. No inferir scraping. El portal CERT@VDE es fuente externa agregada y no debe mezclarse como endpoint propio de Beckhoff.

**Identidad de producto y versiones:** IDs propios con patrones heterogéneos (p.ej. 2025-001, 2020-01, 2019-01); títulos y versiones de advisory, productos Beckhoff, componentes afectados y rangos/versiones de producto dependen del contenido de cada PDF/CSAF. RSS guid es opaco y no identificador de vulnerabilidad. Algunos advisories incluyen CVE; cobertura/estabilidad de CVE no garantizada. Extraer sólo metadatos descriptivos de vulnerabilidad; nunca PoC/código.

**Licencia y redistribución:** CONTENIDO: no se verificó licencia abierta, permiso general de extracción/republicación, ni condiciones específicas para advisories/PDF/CSAF. Tratar texto, tablas, logos e imágenes como contenido con derechos reservados; uso mínimo de metadatos factuales y enlaces, no redistribuir copias o contenido sustancial hasta revisión jurídica (REVIEW_REQUIRED). SOFTWARE CLIENTE: no hay cliente de Beckhoff requerido; cualquier parser propio queda sujeto a licencias independientes, no confundir con licencia del contenido. Controles: Acceso público no implica licencia de redistribución, uso comercial, publicación de copias o creación de derivados. Mantener enlaces al original, atribuir ‘Beckhoff Automation GmbH & Co. KG’ y fecha de revisión; almacenar sólo identificadores/metadatos factuales mínimos mientras licencia no verificada. Redistribución/publicación comercial: REVIEW_REQUIRED. No redistribuir PoCs ni instrucciones operativas de explotación.

**Valor y límites:** Fuente primaria de avisos OT del fabricante, relevante para IPC/Embedded PC, TwinCAT, TwinCAT/BSD y tecnologías Beckhoff; advisories describen mitigaciones y productos/versiones. Ficha limitada al conjunto ‘Beckhoff Security Advisories’: índice/PDF/RSS son comprobados; CSAF se afirma oficialmente pero su endpoint no fue comprobado; CERT@VDE es componente externo. La disponibilidad de advisory no implica vulnerabilidad explotable en toda configuración. No se ha establecido API, completitud histórica, SLA/cadencia ni licencia de contenido.

### 43. WAGO PSIRT / Security Advisories

**Fuente / editor:** WAGO GmbH & Co. KG; advisories distributed/hosted via CERT@VDE (VDE Association for Electrical, Electronic & Information Technologies). **Dominio:** wago.com; certvde.com; wago.csaf-tp.certvde.com. **Prioridad sugerida por la ficha:** high. **Confianza:** high for verified URLs, RSS/HTML/CSAF formats and sample advisory fields; medium for overall feed scope; reuse rights, full historical coverage, limits and cadence guarantee UNKNOWN

**URL canónica:** https://www.wago.com/global/products/automation-technology/psirt [286] [287] [288] [289] [290] [291]

**Acceso y formatos verificados:** Public unauthenticated HTTPS HTML advisory pages verified; Public unauthenticated RSS 2.0 feeds verified; WAGO feed contains title, summary/description, advisory link, GUID and pubDate; Public unauthenticated CSAF 2.0 JSON advisory verified for VDE-2026-020; white TLP distribution label is in document; No API beyond the specific public endpoints above verified; do not infer one [286] [287] [288] [289]

**Endpoints comprobados:** https://www.wago.com/global/rss/psirt/rss.xml — WAGO PSIRT RSS 2.0, fetched successfully; https://certvde.com/en/advisories/vendor/wago/feeds/rss/ — CERT@VDE WAGO vendor RSS 2.0, fetched successfully; https://certvde.com/en/advisories/VDE-2026-020 — individual advisory HTML; https://wago.csaf-tp.certvde.com/.well-known/csaf/white/2026/vde-2026-020.json — individual CSAF 2.0 JSON example (exact file confirmed) [286] [287] [288] [289] [290]

**Descarga completa:** UNKNOWN: complete historical corpus bulk download/export, archive completeness, and download mechanism not verified. Individual feed/document fetch works. The RSS responses are long and extraction display truncates, so that is not evidence of a complete historical download. Individual CSAF JSON document is retrievable.

**Incremental / cadencia / historial:** RSS is the only verified change-notification mechanism. Feed exposes item dates and IDs/links; stable semantics for update/delete events, guaranteed retention, replay, delta tokens, or cursor pagination UNKNOWN. Do not infer incremental API behavior. Cadencia: No guaranteed cadence/SLA documented/verified. CERT@VDE vendor feed exposes lastBuildDate; items have pubDate. At review, feed reported lastBuildDate 2026-11-06; this is observed metadata, not a promise. Historial: Individual HTML/CSAF records can provide revision history; verified VDE-2026-020 shows initial release 2026-03-23, version 1.0.0 and one revision. RSS has dated item history but feed retention/completeness and preservation of prior revisions UNKNOWN.

**Límites y autenticación:** Endpoints tested are publicly accessible without authentication. Rate limits, quotas, pagination parameters, feed item cap/retention, and service availability guarantees UNKNOWN. No pagination or auth mechanism verified. RSS extraction was truncated by the research reader; complete response size/retention not independently established.

**Identidad de producto y versiones:** VDE advisory IDs (e.g. VDE-2026-020), titles, timestamps, vulnerability summaries, affected product models and firmware ranges/fixed versions are present in verified advisory. CSAF includes tracking.id/aliases/revision_history and product_tree identifiers (example CSAFPID-11001 through CSAFPID-11016), plus CVE/CVSS fields where supplied. WAGO RSS GUIDs are present but their permanence/meaning UNKNOWN. CVE identifiers are not universal and must not be assumed for every item.

**Licencia y redistribución:** REVIEW_REQUIRED for reuse of advisory content. No explicit content license, blanket permission to republish, or public-domain/CC license verified on WAGO PSIRT or the checked CERT@VDE advisory/feed. CSAF document's TLP:WHITE label governs sharing restrictions/distribution markings, not a verified copyright license. Do not treat software license terms as content license. Conservative policy: retain source links and metadata only; seek written permission/legal review before reproducing substantial text, redistributing full advisories, or commercial/public republishing. Controles: Metadata-only indexing with source attribution and canonical links is the conservative default, subject to legal review. Full text, RSS/CSAF bulk mirroring, derived commercial datasets, and public republishing: REVIEW_REQUIRED; permission/license UNKNOWN. Attribute WAGO GmbH & Co. KG and CERT@VDE, advisory ID, source URL and retrieval/review date; do not imply endorsement. TLP:WHITE is present in the example CSAF, but does not independently resolve copyright/reuse rights.

**Valor y límites:** High-value primary-source OT manufacturer PSIRT stream covering WAGO products; records can identify affected hardware/product models, firmware ranges, remediations and revision data, and some advisories are available as machine-readable CSAF. Broad source record here covers WAGO PSIRT advisories surfaced through WAGO/CERT@VDE, not every WAGO security notice or software release note. Product scope varies per advisory. Historical completeness, feed retention, formal reuse license, rate limits and cadence guarantees are UNKNOWN. Exploitation references should be stored only as metadata; do not fetch/execute PoCs or code.

### 44. Phoenix Contact PSIRT security advisories

**Fuente / editor:** Phoenix Contact GmbH & Co. KG (advisories distributed with CERT@VDE). **Dominio:** OT cybersecurity / vulnerability advisories. **Prioridad sugerida por la ficha:** high. **Confianza:** medium — primary PSIRT process/page and an official PDF advisory plus CERT@VDE HTML were inspected. Bulk access, CSAF retrieval, full history and content rights remain unverified.

**URL canónica:** https://www.phoenixcontact.com/en-pc/service-and-support/psirt [292] [293] [294] [295] [296] [297] [298]

**Acceso y formatos verificados:** HTML advisory pages at CERT@VDE; individual advisory documents as PDF from Phoenix Contact; advisory explicitly links an individual CSAF JSON document.; Public web access verified for HTML/PDF without login; the individual CSAF URL is evidenced by citation but successful retrieval was not verified.; PSIRT describes Recent security advisories, newsletter subscription and advisories grouped by year; no supported API, machine-readable catalog index, RSS, or bulk export verified. [292] [293] [294] [295]

**Endpoints comprobados:** https://www.phoenixcontact.com/en-pc/service-and-support/psirt — official PSIRT page; Recent security advisories section; HTML page opened and verified.; https://certvde.com/en/advisories/VDE-2026-060 — individual CERT@VDE advisory HTML page opened and verified.; https://assets.phoenixcontact.com/file/53de810a-f3f1-454e-b444-d215626d266c/media/original?pcsa-2026-00007_vde-2026-060.pdf — official Phoenix Contact advisory PDF; opened and verified.; https://phoenixcontact.csaftp.certvde.com/.well-known/csaf/white/2026/vde-2026-060.json — exact CSAF JSON URL cited by the official advisory; fetch did not render content, so endpoint availability/downloadability REVIEW_REQUIRED.; https://certvde.com/de/advisories/vendor/phoenixcontact/ — vendor advisory overview linked from the official advisory; current access/content not independently verified.; https://certvde.com/en/advisories/vendor/phoenixcontact/ — vendor overview URL found in search; not opened; REVIEW_REQUIRED. [292] [293] [294] [295] [296]

**Descarga completa:** UNKNOWN. No documented bulk archive/full corpus download was found. Individual PDF advisories are openly accessible; site claims advisories are grouped by year and recent ones appear on PSIRT page. Do not assume complete-history export or scrape undocumented page structures.

**Incremental / cadencia / historial:** No documented API, feed protocol, cursor, delta, or pagination contract verified. PSIRT says page content is updated when new vulnerability information/advisories become available and offers a newsletter; newsletter is not established as a data feed. Individual CSAF link is available per advisory where exposed by CERT@VDE. Cadencia: Event-driven; Phoenix Contact says the page is updated as soon as new vulnerability information (e.g. advisories) is available and elsewhere calls the website regularly updated. No fixed publication schedule or guaranteed interval documented. Two-business-day acknowledgement applies to vulnerability reports, not advisory publication. Historial: The Phoenix Contact vulnerability-handling document says advisories are grouped by year and standardized advisories include unique advisory ID and revision history. A checked advisory contains PCSA-2026-00007 and VDE-2026-060; its PDF lists version 1.0.0 initial revision, while CERT@VDE HTML lists 1.0.0 and 1.0.1. Historical completeness/retention is UNKNOWN.

**Límites y autenticación:** No login required for the verified HTML/PDF examples. Access controls, rate limits, pagination parameters, API quotas, robots/scraping permissions and guaranteed availability are UNKNOWN. Do not infer a bulk endpoint or scrape/API contract. CSAF fetch itself was not verified despite link in advisory.

**Identidad de producto y versiones:** Advisories use Phoenix Contact PCSA identifiers and CERT@VDE VDE identifiers; standard fields described include title, affected products, impact, CVSS v3 score/vector, mitigation, remediation and revision history. Example identifies article/order numbers, product names and affected/fixed firmware versions. Advisories may include CVE/CWE and external references; field completeness varies and should be validated per record.

**Licencia y redistribución:** REVIEW_REQUIRED for reuse rights of advisory text, PDFs, HTML, CSAF content, product/version tables and images. No explicit content license or permission for commercial reuse/publication/redistribution was verified. Treat content as copyrighted, use only minimal factual metadata internally pending rights review, and do not assume the permissive license of any CSAF client/software applies to advisory content. Controles: Phoenix Contact advisory includes legal disclaimer and links/acknowledgements; neither the examined pages nor handling document establishes an affirmative redistribution or republication license. Commercial use, public republication, bulk mirroring, and redistribution: REVIEW_REQUIRED; obtain permission/legal review. Preserve source attribution and advisory IDs if limited citation is permitted. Newsletter terms and third-party CERT@VDE hosting terms also need review.

**Valor y límites:** High-value primary OT manufacturer vulnerability data with concrete affected/fixed product versions, order numbers, severity/CVSS, mitigations, remediation and revision history. Scope is Phoenix Contact products/solutions/services, not a general vulnerability database. Publication is selective after confirmation and availability of fix/mitigation. No verified full-corpus download, stable machine interface, synchronization contract, or content license; individual advisories and CERT@VDE distribution are distinct components.

### 45. Bosch Rexroth Security Advisories

**Fuente / editor:** Bosch Rexroth AG. **Dominio:** boschrexroth.com. **Prioridad sugerida por la ficha:** high. **Confianza:** medium: official listing, product-security page, and legal notice reviewed; feed exact URL and content license remain unverified.

**URL canónica:** https://www.boschrexroth.com/en/dc/product-security/security-advisories/ [299] [300] [301] [302]

**Acceso y formatos verificados:** Public HTML listing with Security Advisory ID, assigned CVE IDs, CVSS, affected products, title, publication date, and last update; public standalone PDF advisory links are present in Bosch media hosting.; Official page states a feed exists; exact RSS endpoint/feed format UNKNOWN. No verified JSON/API, bulk export, sitemap contract, or documented programmatic access.; Access to the listing and the cited PDF is publicly reachable without observed authentication. [299] [300] [301] [302]

**Endpoints comprobados:** https://www.boschrexroth.com/en/dc/product-security/security-advisories/ (HTML advisory listing; confirmed; page output includes advisory fields/records); https://dc-mkt-prod.cloud.bosch.tech/xrm/media/global/company/security_advisories/bosch-sa-741752.pdf (direct PDF advisory for BOSCH-SA-741752, primary document); RSS feed: existence and notice verified on official listing (subscribing for notifications; only Bosch Rexroth products included), but exact feed URL UNKNOWN [299] [300] [301] [302]

**Descarga completa:** UNKNOWN: no complete downloadable corpus or official bulk export is documented/verified. Individual PDFs are linked from listing; download-all completeness not established.

**Incremental / cadencia / historial:** RSS is offered for new advisory notifications, but exact URL, payload, retention/backfill, delivery semantics, and completeness are UNKNOWN. No delta token, cursor, or incremental API documented. Listing itself is the only verified index; do not infer scraping/API. Cadencia: No fixed publication/update interval documented. Advisories are published as identified; index exposes publication date and last-update date. Feed described as notifying subscribers of new advisories. Historial: Listing includes Publication Date and Last Update. Individual advisory documents may provide revision/date detail; no revision endpoint or changelog for the corpus verified. Example BOSCH-SA-741752 published 2021-09-29 and last updated 2022-08-25 on listing.

**Límites y autenticación:** No authentication observed for public listing or example PDF. No official pagination, rate limit, retention policy, bulk limit, or authentication requirements documented/verified. RSS scope explicitly excludes non-Bosch Rexroth products. Exact feed URL UNKNOWN.

**Identidad de producto y versiones:** Listing provides BOSCH-SA identifiers, CVE IDs (where assigned), CVSS, affected product names and sometimes ordering/product numbers, affected version ranges, publication/last-update dates. Example BOSCH-SA-757244 shows CVE-2025-2813, CVSS 7.5 and named fieldbus couplers/version data; BOSCH-SA-741752 lists CVE-2021-23855 through CVE-2021-23858 and IndraMotion MLC/XLC product details. Exploitation content not collected; CVEs treated only as metadata.

**Licencia y redistribución:** Conservative: CONTENT license UNKNOWN; no explicit open license located for advisory text/PDFs or metadata. Do not assume software/client licenses grant rights to advisory content. Legal notice reserves rights and cautions against reproduction/use; jurisdiction-specific notice wording differs. REVIEW_REQUIRED for any reuse beyond linking and minimal factual metadata needed for internal reference. Controles: Attribution should identify Bosch Rexroth AG and link to canonical advisory/document; attribution alone does not authorize republication. Commercial reuse, public redistribution, republishing full text/PDFs, or incorporating content into a paid product: REVIEW_REQUIRED / obtain written permission or legal review. A regional official legal notice describes complete/partial website reuse for public or commercial purposes as requiring prior consent (verify applicable jurisdiction). No specific advisory-content redistribution grant verified.

**Valor y límites:** High-value primary manufacturer source for OT product vulnerabilities/remediation metadata and affected product/version ranges. One fiche only: corpus spans Bosch Rexroth offerings and potentially broader services; RSS is explicitly Rexroth-products-only, so it must not be treated as a comprehensive Bosch-group feed. HTML listing and individual PDFs are verified; exact RSS URL, bulk acquisition, machine-readable schema, API, pagination, full-history completeness, and fixed cadence are not verified. Do not execute/download code or PoCs; CVE references are metadata only.

### 46. B&R Industrial Automation Cyber Security Advisories and Notices

**Fuente / editor:** B&R Industrial Automation (ABB group). **Dominio:** OT / industrial automation cybersecurity. **Prioridad sugerida por la ficha:** high. **Confianza:** high para el proceso, listado de avisos, atributos publicados y formatos anunciados; medium para disponibilidad/acceso histórico; endpoints directos de feeds y condiciones de licencia UNKNOWN.

**URL canónica:** https://www.br-automation.com/en/service/cyber-security/cyber-security-advisories-and-notices/ [303] [304] [249] [305] [306]

**Acceso y formatos verificados:** HTML público en la página de advisories; los avisos individuales incluyen documentos PDF enlazados.; CSAF/ROLIE y RSS se anuncian mediante el portal ABB como opciones de notificación/consumo; endpoints exactos, esquema/versiones y requisitos de acceso: UNKNOWN; no asumir API. [303] [304] [249] [305]

**Endpoints comprobados:** https://www.br-automation.com/en/service/cyber-security/cyber-security-advisories-and-notices/ — página de avisos e enlaces de documentos; informes que el portal ABB publica también avisos B&R.; https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications — portal ABB compartido; la página lista avisos B&R con identificadores y revisiones; anuncia RSS y CSAF feeds, pero no se pudo verificar aquí la URL final de los feeds.; https://www.br-automation.com/fileadmin/SA24P011-d8aaf02f.pdf — PDF oficial de aviso B&R, ejemplo verificable de descarga directa.; https://www.br-automation.com/fileadmin/SA25P002-f6a69e61.pdf — PDF oficial de aviso B&R, ejemplo verificable de descarga directa. [303] [304] [249] [305] [306]

**Descarga completa:** Avisos individuales en PDF enlazados desde la página oficial y portal ABB; la existencia de un paquete completo, exportación masiva o descarga total no está documentada: UNKNOWN.

**Incremental / cadencia / historial:** ABB anuncia RSS para nuevos avisos y CSAF/ROLIE machine-readable; la documentación no revela el endpoint preciso ni garantías de cursor, delta, orden, retención o paginación. Sincronización incremental implementable sólo tras verificación del feed concreto; no inferir scraping. Cadencia: Sin intervalo fijo documentado; publicación al comunicar hallazgos/remediaciones notables. El índice muestra registros históricos desde 2019 y fechas de publicación/actualización. Historial: Índice web incluye avisos antiguos y marcas de actualización; tabla del portal ABB muestra revisiones (PDF/CSAF) y fechas para numerosos avisos. Retención y exhaustividad del histórico: UNKNOWN.

**Límites y autenticación:** Páginas públicas consultables sin autenticación en la revisión; se desconoce autenticación, límites/rate limits, paginación y disponibilidad del feed. La web mantiene un listado extenso; no se afirma acceso automatizado ni límites no documentados.

**Identidad de producto y versiones:** Avisos usan identificadores B&R como SA24P011, SA25P002 o SA26P001; el índice/portal expone título, producto, fecha y revisión. Avisos describen productos/Versiones afectadas y medidas; detalle específico varía por documento. Algunas filas antiguas carecen de título visible en extracción. CVE puede aparecer, pero no debe suponerse universal.

**Licencia y redistribución:** Licencia de los avisos/contenido: UNKNOWN; no se localizó licencia abierta ni permiso explícito de reutilización. Tratar como contenido propietario, sólo uso interno para análisis y enlaces/metadatos mínimos; revisión legal requerida antes de republicar o redistribuir. No confundir la licencia del contenido con la de software/herramientas cliente, que no aplica/no fue evaluada. Controles: Atribuir a B&R Industrial Automation/ABB, citar el aviso y conservar enlace/fecha/revisión. Redistribución de PDFs/CSAF, publicación de copias, uso comercial, extracción sistemática o republicación de texto: REVIEW_REQUIRED; no conceder permiso por inferencia. Enlaces y metadatos factuales mínimos sujetos a revisión de términos aplicables.

**Valor y límites:** Fuente primaria de vulnerabilidades, versiones/productos afectados y mitigaciones para PLCs, Automation Runtime/Studio, APROL y otros productos B&R. Es una ficha de fuente, no catálogo integral de vulnerabilidades OT ni de todo ABB. Separar avisos B&R de los demás avisos ABB en el portal; éste agrega múltiples divisiones de negocio.

### 47. CODESYS Security Advisories

**Fuente / editor:** CODESYS Group / CODESYS GmbH. **Dominio:** codesys.com. **Prioridad sugerida por la ficha:** high. **Confianza:** medium; alta para existencia, editor, índice, listado, PDF individual y fechas/productos; baja/desconocida para endpoint CSAF, sincronización, límites, licencias y redistribución.

**URL canónica:** https://us.codesys.com/ecosystem/security/latest-codesys-security-advisories/ [307] [308] [309] [310] [311]

**Acceso y formatos verificados:** Índice HTML público, sin autenticación observada en acceso web; Advisories individuales en PDF; el índice de advisories recientes muestra la etiqueta/enlace CSAF para entradas actuales; CSAF: formato indicado explícitamente para algunos registros, pero URL directa de fichero/endpoint no comprobada; UNKNOWN [307] [308] [309] [310]

**Endpoints comprobados:** https://us.codesys.com/ecosystem/security/latest-codesys-security-advisories/ (índice oficial HTML; tabla de advisories y entradas de descarga); https://api-www.codesys.com/fileadmin/user_upload/CODESYS_Group/Ecosystem/Up-to-Date/Security/Security-Advisories/Advisory2025-08_CDS-94690.pdf (PDF oficial 2025-08; evidencia de descarga individual); https://customers.codesys.com/fileadmin/data/customers/security/Coordinated-Disclosure-Policy.pdf (política de divulgación, PDF) [307] [308] [309] [310] [311]

**Descarga completa:** No se verificó un paquete completo ni export/descarga masiva. El índice HTML enumera advisories y ofrece links de descargas individuales; PDF oficial comprobado. No asumir endpoint de colección/API.

**Incremental / cadencia / historial:** UNKNOWN. No se verificó API, feed, delta, cursor, marca temporal de sincronización ni mecanismo de notificación automatizado. Revisar índice oficial y obtener únicamente archivos vinculados de forma explícita. Cadencia: Sin intervalo o calendario fijo documentado. La página se actualiza al publicarse advisories; presenta columna Last update y fechas por entrada. Frecuencia irregular/no inferible. Historial: La página conserva una lista histórica visible de entradas que se remonta al menos a 2016; hay numeración anual (YYYY-NN), fechas y títulos. No se verificó historial de revisiones por advisory, changelog, fecha de retirada ni garantía de retención; algunas fechas/números aparecen fuera de orden y hay duplicado visible de 2019-08.

**Límites y autenticación:** Acceso público al índice/PDF sin login observado. Autenticación para obtener documentos desconocida. Paginación, límites de tasa, límites de descarga y estabilidad de URLs: UNKNOWN. Consulta web directa al índice funcionó; petición automatizada no verificada por respuesta 429/bloqueo, lo que no constituye especificación oficial. No inferir scraping ni API.

**Identidad de producto y versiones:** Advisories identificados por número anual (p. ej. 2025-08) y algunos PDFs incorporan ID interno CDS (p. ej. CDS-94690). Tabla incluye fecha, número, producto/título y descargas. CVE/CVSS, versiones afectadas/corregidas, versiones de producto, fabricante/dispositivo: revisar cada advisory; no están garantizados globalmente y fabricantes OT determinan adopción/tiempo de actualizaciones según nota de CODESYS.

**Licencia y redistribución:** REVIEW_REQUIRED. No se encontró licencia explícita de reutilización del texto/PDF de advisories ni términos particulares de CSAF; los términos comerciales generales no conceden una licencia del contenido de advisories y distinguen contratos de licencia de software. Tratar como contenido protegido, uso interno/enlace únicamente hasta obtener permiso o licencia aplicable. Licencia del cliente/software CODESYS separada: no aplicable a los avisos como supuesto. Controles: REVIEW_REQUIRED. No dar por autorizadas redistribución, republicación, indexación comercial, extracción de texto, alojamiento de copias ni inclusión en producto/servicio público. Atribuir a CODESYS Group y enlazar al documento original si se cita; atribución no sustituye permiso. Los términos sobre reutilización de advisories no se verificaron.

**Valor y límites:** Fuente primaria del fabricante de software OT: avisos de vulnerabilidad con recomendaciones, mitigaciones/actualizaciones, fechas y producto; PDFs y CSAF señalados en tabla reciente. Grupo heterogéneo de advisories CODESYS, no catálogo único normalizado; la divulgación no garantiza adopción en equipos de terceros. No acceder/descargar/ejecutar PoCs; conservar únicamente metadata de explotación. CSAF disponible indicado por el índice para registros recientes, pero endpoint y cobertura histórica desconocidos.

## Consolidación de fuentes y duplicados

El registro histórico `DJI-SECURITY` se conserva por procedencia y compatibilidad, queda `blocked` y apunta en sus notas al perfil actual `DJI-DSRC-VULNERABILITY-REPORTING`; ninguno representa un feed público de advisories ni autoriza recolectar reportes privados. Autel conserva su ID estable, pero el nombre visible ahora identifica la página Data Security y aclara que no se verificó un feed público. El campo `research.catalog_yaml_proposal` conserva propuestas originales en texto para trazabilidad; no es el registro activo, no está validado como formato de ingestión y no debe alimentar conectores.

Las 106 fichas de tarea no equivalen a 106 registros upstream únicos. Se mantuvieron 55 entradas previas y se agregaron 49 registros nuevos, para un total de 104. Investigaciones repetidas/complementarias se consolidaron sin perder evidencia: NVD API 2.0 con el componente CPE; GitHub Advisory Database general con el examen de su vista/ecosistema npm; CERT/CC Vulnerability Notes con su API pública; y Exploit-DB con las variantes “solo metadatos” y “repositorios de investigación”. CISA ICS/CSAF, Cisco PSIRT y Axis se enriquecieron en sus entradas existentes. El programa de reporte de vulnerabilidades DJI se conserva como una fuente separada de contacto/divulgación, no como feed de advisories.

## Fichas añadidas en esta continuación

### 48. Moxa Security Advisories

**Editor/publicador:** Moxa Inc. / Product Security Incident Response Team (PSIRT). **Dominio:** ot-security. **Prioridad propuesta por la ficha:** high. **Confianza:** high para endpoints, estructura RSS 2.0, política y términos; medium para disponibilidad homogénea de contenido de fichas; unknown para límites/cadencia y completitud histórica.

**URL canónica:** <https://www.moxa.com/en/support/product-support/security-advisory/security-advisories-all>. **Documentación:** <https://www.moxa.com/en/support/product-support/security-advisory/cybersecurity-vulnerability-management-policy>.

**Endpoints verificados:**
- <https://www.moxa.com/en/support/product-support/security-advisory/security-advisories-all> — endpoint revisado; ver limitaciones en la ficha
- <https://www.moxa.com/en/rss/moxa-security-advisory> — endpoint revisado; ver limitaciones en la ficha
- <https://www.moxa.com/en/support/product-support/security-advisory/cybersecurity-vulnerability-management-policy> — endpoint revisado; ver limitaciones en la ficha
- <https://www.moxa.com/en/terms-of-use> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Listado HTML público: advisories con ID/nombre/última actualización y filtro de series de productos.
- Feed RSS 2.0 público, XML; items contienen título, descripción HTML, URL del advisory y pubDate.
- Fichas HTML individuales; algunas muestran contenido completo, otras pueden presentar solicitud de inicio de sesión (p. ej. 'Please sign in').

**Descarga completa:** No se verificó exportación/descarga integral del corpus. RSS devuelve documento XML legible públicamente pero no se documenta como dump completo; la página All Security Advisories dispone de registros históricos/paginación observada, no existe evidencia de endpoint de descarga total.

**Sincronización incremental:** RSS utilizable para detectar nuevas publicaciones/cambios; Moxa confirma que existe el Security Advisories RSS Feed. No se documentan cursor, delta contract, tombstones, frecuencia de actualización ni garantía de retención/completitud. No inferir API ni scraping.

**Cadencia:** Publicación orientada al resultado de cada investigación; política indica publicación de resultados en sección Security Advisory y seguimiento de actualizaciones, sin calendario/cadencia fija verificable. RSS contiene pubDate.

**Historial y revisiones:** Las fichas pueden incluir Revision History (versiones, descripción y fechas); confirmado en ejemplo MPSA-221108 V1.0–V1.2. El listado expone LAST UPDATED; RSS incluye pubDate. Retención exhaustiva e inmutabilidad de revisiones: UNKNOWN.

**Límites, autenticación y paginación:** Listado y RSS accesibles sin autenticación en comprobación; ficha representativa pidió sign-in en encabezado aunque su contenido fue extraíble públicamente. Moxa indica cuenta necesaria para Follow Updates por producto; documentos/subsitios pueden requerir cuenta. URLs paginadas observadas como ?page=18; número máximo de páginas, tamaño/límites, rate limit y reglas de paginación: UNKNOWN.

**Identificadores, productos y versiones:** Las fichas incluyen Security Advisory ID MPSA-..., versión/revisión, fecha, CVE cuando aplica, impacto/CWE/CVSS, series/modelos afectados, versiones de firmware/software/sistema y soluciones. Política declara que advisories informan vulnerabilidades, productos/versiones afectados, mitigación y remediación cuando corresponda.

**Licencia y redistribución:** Conservador: REVIEW_REQUIRED para almacenar o republicar contenido. Términos de uso de Moxa reservan titularidad y prohíben copiar, distribuir, publicar, modificar o vender Materials salvo permiso explícito. La excepción para 'Documents' permite uso informativo no comercial con aviso de copyright, sin modificaciones y sin copiar/publicar en un ordenador de red o difundir en medios; no confirmar que cada advisory entra en esa categoría. No es licencia abierta. Sin permiso escrito, no redistribuir/publicar contenido íntegro, comercializarlo ni crear derivados. En las condiciones específicas para Documents: uso informativo/no comercial, aviso de copyright en copias, sin modificaciones ni publicación en network computer o broadcast; otros usos requieren autorización expresa. Separar metadata factual mínima (IDs/fechas/enlaces) del texto sustantivo; base legal y licencia de extracción automatizada: REVIEW_REQUIRED. No se halló requisito genérico de atribución aplicable específicamente a advisories, salvo copyright notice donde aplique el régimen Documents.

**Valor y limitaciones:** Fuente primaria del fabricante OT; alta utilidad para vulnerabilidades, CVE, productos/modelos/versiones afectados y mitigaciones. El grupo contiene listado, RSS y fichas, no asumir interfaz API. Contenido y acceso de ficha no uniformes; descarga íntegra, historial exhaustivo y condiciones de reutilización específicas de advisory no verificados. Solo metadata de explotación, no descargar ni ejecutar PoCs.

**Evidencia primaria revisada:**
- <https://www.moxa.com/en/support/product-support/security-advisory/security-advisories-all>
- <https://www.moxa.com/en/rss/moxa-security-advisory>
- <https://www.moxa.com/en/support/product-support/security-advisory/cybersecurity-vulnerability-management-policy>
- <https://www.moxa.com/en/support/product-support/security-advisory/arm-based-computer-improper-privilege-management-vulnerability>
- <https://www.moxa.com/en/terms-of-use>
- <https://www.moxa.com/en/support/product-support/security-advisory/security-advisories-all?page=18>

### 49. Advantech Product Security / ACIRT; Advantech Czech ICR security notifications (separately identified component)

**Editor/publicador:** Advantech Co., Ltd. (ACIRT public channel); Advantech Czech s.r.o. (ICR portal and restricted digest). **Dominio:** OT / industrial connectivity, embedded and network products. **Prioridad propuesta por la ficha:** high. **Confianza:** high for the official pages, ICR format/access restrictions, and terms; low/UNKNOWN for global ACIRT machine access, coverage, and content rights.

**URL canónica:** <https://www.advantech.com/en-us/security-advisory>. **Documentación:** <https://icr.advantech.com/resources/security-inquiries-and-reports>.

**Endpoints verificados:**
- <https://www.advantech.com/en-us/security-advisory> — official ACIRT contact/reporting page; no machine-readable feed or downloadable advisory endpoint verified in page extraction.
- <https://icr.advantech.com/download/security-notifications> — Advantech Czech ICR documents listing; registration and accepted terms required for Vulnerability Digest.

**Formatos y acceso:**
- Global ACIRT page: advisory feed/file format and access method UNKNOWN; page text confirms reporting by email to ACIRT@advantech.com, not a feed.
- ICR component: individual Security Advisories as PDF; release notes; continuously updated CVRF/XML v1.2 files per product group; listed PGP signature file for ICR-OS digest.
- ICR CVRF files restricted to registered users who agree to Security Information Access Terms; access credentials/download mechanism not documented on public page.

**Descarga completa:** Global ACIRT advisory corpus/download completeness UNKNOWN. ICR publicly lists one 39 MB ICR-OS all-items CVRF XML dated 2026-11-15 and a 438-byte .sig, but it is access-restricted; full corpus availability across all product groups UNKNOWN.

**Sincronización incremental:** UNKNOWN. ICR describes continuously updated CVRF/XML; no delta protocol, change cursor, pagination, API, or documented incremental method. Do not infer scraping/API.

**Cadencia:** Global cadence UNKNOWN. Advantech Czech says digest is continuously updated and advisories/remedies are normally published together unless vulnerability is actively exploited; no guaranteed remediation timeline. Report acknowledgement is attempted within seven calendar days.

**Historial y revisiones:** ICR page lists advisories from 2019 through 2026 and a dated current ICR-OS all-items digest; individual named PDFs evidence advisory history. Global ACIRT history/revision semantics UNKNOWN. CVRF revision/versioning and retention policy UNKNOWN.

**Límites, autenticación y paginación:** Global page's public advisory access/auth, pagination and limits UNKNOWN (official extracted page only provides vulnerability-reporting contact). ICR digest requires registered users and agreement to Security Information Access Terms; terms describe valid agreement, confidentiality duties, intended customer/admin/authorized user access, termination ending access, and no commitment to scope or schedule. Pagination/rate limits UNKNOWN.

**Identificadores, productos y versiones:** Global public ACIRT page requests affected product and firmware version but naming/schema and identifier pattern UNKNOWN. ICR CVRF says each record covers vulnerabilities and affected product versions, split into product-group files; examples include SA-2026-02 and CVE references in advisory titles. No complete global product/version schema verified.

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED / no general content license or open license verified for advisories, CVRF data, or PDFs. Do not treat the CVRF format or client software license as a license to the content. ICR Security Information Access Terms are a separate binding agreement for Security Information; they do not grant IP rights in covered material and impose confidentiality on information marked limited disclosure/amber. Global ACIRT content terms UNKNOWN. Do not republish, redistribute, or commercially/publicly mirror ICR digest/security information without explicit rights-holder permission and review of accepted terms; confidentiality obligations apply to covered Confidential Information and IP rights are not transferred. Public advisory redistribution rights and attribution requirements UNKNOWN; obtain written permission before redistribution/commercial use. No attribution rule verified.

**Valor y limitaciones:** Relevant primary OT-manufacturer vulnerability information, products and affected versions; global ACIRT and Advantech Czech ICR are distinct channels/entities, not one verified unified feed. ICR supplies CVRF/XML and advisory PDFs but digest access is contract-restricted. No verified global API, full-download guarantee, deltas, pagination, public content license, or uniform product coverage. Exclude exploit code/PoCs; retain reference metadata only.

**Evidencia primaria revisada:**
- <https://www.advantech.com/en-us/security-advisory>
- <https://icr.advantech.com/resources/security-inquiries-and-reports>
- <https://icr.advantech.com/download/security-notifications>
- <https://icr.advantech.com/model-selection/router-models/download/416/advantech-security-information-access-terms-20200629.pdf>

### 50. Hitachi Energy Cybersecurity Alerts and Notifications

**Editor/publicador:** Hitachi Energy Ltd.. **Dominio:** OT / energía industrial. **Prioridad propuesta por la ficha:** high. **Confianza:** media — páginas y enlaces oficiales confirmados visualmente; formato, cuerpo documental, cobertura y términos de reutilización no verificados.

**URL canónica:** <https://www.hitachienergy.com/products-and-solutions/cybersecurity/alerts-and-notifications>. **Documentación:** <https://publisher.hitachienergy.com/preview?DocumentID=9AKK107991A7713&LanguageCode=en&DocumentPartId=&Action=Launch>.

**Endpoints verificados:**
- <https://www.hitachienergy.com/products-and-solutions/cybersecurity/alerts-and-notifications> — página oficial visible; incluye encabezado ‘List of Cybersecurity Advisories and Notifications’, enlace a policy, inscripción y clave PGP; en la inspección el listado de items no apareció en el contenido extraído/renderizado.
- <https://www.hitachienergy.com/products-and-solutions/cybersecurity/alerts-and-notifications/subscribe> — página de suscripción oficial (el sitio enlaza también una ruta localizada /language-masters/en/offering/solutions/cybersecurity/alerts-and-notifications/subscribe).
- <https://publisher.hitachienergy.com/preview?DocumentID=9AKK107991A7713&LanguageCode=en&DocumentPartId=&Action=Launch> — documento oficial identificado como Digital Products Vulnerability Handling Policy; contenido no pudo verificarse porque el visor devolvió error tras cargar.
- <https://publisher.hitachienergy.com/preview?DocumentID=8DBD000230&LanguageCode=en&DocumentPartId=&Action=Launch> — URL oficial de preview de un advisory (RADIUS Vulnerability in AFS, AFR and AFF Series, según resultado indexado); no se descargó el documento.
- <https://publisher.hitachienergy.com/preview?DocumentID=9AKK107991A8160&LanguageCode=en&DocumentPartId=&Action=Launch> — enlace oficial denominado ‘Our PGP key to verify the document signature’.

**Formatos y acceso:**
- Página HTML pública accesible sin autenticación observada; consentimiento/cookies presentes.
- Avisos enlazados por identificadores DocumentID en el publisher oficial; el formato final/adjunto no quedó verificable durante esta revisión. No asumir PDF/API/feed.
- La suscripción promete alertas y notificaciones regulares por formulario; canal exacto y requisitos adicionales UNKNOWN.

**Descarga completa:** UNKNOWN. No se verificó descarga completa de un corpus ni descarga de un advisory. El sitio ofrece enlaces ‘preview’/‘Download now’; no se identificó endpoint de exportación global. No descargar código ni PoCs.

**Sincronización incremental:** UNKNOWN. No se verificó feed RSS/Atom, API, delta, cursor ni mecanismo de sincronización incremental; no inferirlos ni implementar scraping.

**Cadencia:** La página de suscripción dice ‘regular alerts and notifications’; intervalo/cronograma y SLA UNKNOWN.

**Historial y revisiones:** Hay advisory con revision letter en resultados/documentos publicados (ejemplo indexado: 8DBD000230-A); revisión previa, changelog, historial completo y política de retención UNKNOWN. Listado dinámico no expuso entradas en esta comprobación.

**Límites, autenticación y paginación:** Acceso a páginas consultadas sin login visible, sujeto a consentimiento de cookies. Formulario de suscripción requerido para recibir avisos. Límites de consulta/descarga, rate limits, autenticación de documentos, paginación y cobertura del listado UNKNOWN.

**Identificadores, productos y versiones:** DocumentID publisher observado: 8DBD000230; título asociado en resultado oficial: vulnerabilidad RADIUS en AFS/AFR/AFF. Ejemplos oficiales indexados incluyen IDs 8DBD000237 y 8DBD000226. Advisory suele identificar productos/versiones en el documento individual; no se pudo verificar versión afectada/corregida de la muestra. CVE, CWE y otros campos por aviso: UNKNOWN hasta inspeccionar cada documento.

**Licencia y redistribución:** El footer de la página oficial indica ‘© Hitachi Energy Ltd 2026. All rights reserved’. No se verificó licencia abierta ni permiso de reutilización del texto de advisories. Tratar el contenido como propietario y con derechos reservados; revisión legal necesaria antes de almacenar o redistribuir copias sustanciales. Esto es independiente de la licencia de cualquier software cliente (no aplica/UNKNOWN). No republicar ni redistribuir contenido íntegro, comercializarlo, republicarlo en un producto/servicio o publicar espejos sin permiso expreso/licencia verificada. Mantener enlace y atribución ‘Hitachi Energy Ltd.’, DocumentID, revisión y fecha si se usan metadatos permitidos; condiciones precisas de atribución y reutilización UNKNOWN. Verificar firma PGP según indicación del publisher cuando se obtenga documentalmente, sin asumir integridad ya comprobada.

**Valor y limitaciones:** Fuente primaria del fabricante OT para vulnerabilidades, mitigaciones y avisos sobre productos Hitachi Energy; puede aportar identificación del producto y versiones en cada aviso. Registro limitado a la ficha/página central: no equivale a cubrir productos individuales, repositorios de software, CISA u otras fuentes. La lista de avisos y el contenido completo no pudieron ser verificados en esta revisión; sin integración automatizada ni republicación hasta resolver acceso, cobertura y derechos.

**Evidencia primaria revisada:**
- <https://www.hitachienergy.com/products-and-solutions/cybersecurity/alerts-and-notifications>
- <https://www.hitachienergy.com/products-and-solutions/cybersecurity/alerts-and-notifications/subscribe>
- <https://www.hitachienergy.com/products-and-solutions/cybersecurity>
- <https://publisher.hitachienergy.com/preview?DocumentID=9AKK107991A7713&LanguageCode=en&DocumentPartId=&Action=Launch>
- <https://publisher.hitachienergy.com/preview?DocumentID=8DBD000230&LanguageCode=en&DocumentPartId=&Action=Launch>
- <https://publisher.hitachienergy.com/preview?DocumentID=9AKK107991A8160&LanguageCode=en&DocumentPartId=&Action=Launch>

### 51. GE Vernova cybersecurity advisories

**Editor/publicador:** GE Vernova Inc. (business-unit pages; Gas Power listing and separate Steam Power listing verified). **Dominio:** gevernova.com. **Prioridad propuesta por la ficha:** High for OT product vulnerability monitoring; integration priority conditional on explicit authorization and manual/official delivery paths because bulk machine interface and republication rights are unverified.. **Confianza:** Medium for verified public landing pages, one direct PDF, portal access distinction, and website terms; low for completeness, systematic data fields, update synchronization and uninspected business-unit components. Review date requested: 2026-11-14.

**URL canónica:** <https://www.gevernova.com/security>. **Documentación:** <https://www.gevernova.com/gas-power/products/digital-and-controls/cybersecurity/security-advisories>.

**Endpoints verificados:**
- <https://www.gevernova.com/gas-power/products/digital-and-controls/cybersecurity/security-advisories %28Gas Power public listing; interactive filters; page states 91 security documents at inspection%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.gevernova.com/steam-power/services/automation-controls/cyber/security-advisories %28Steam Power public listing%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.gevernova.com/content/dam/gepower-new/global/en_US/documents/cyber-security/pdfs/SecurityAdvisory_ImproperAuthentication_SWMFS.pdf %28direct primary PDF example; Smallworld SWMFS, CVE-2025-3222%29> — endpoint revisado; ver limitaciones en la ficha
- <UNKNOWN: no documented API, JSON/feed, sitemap contract, or stable bulk-download endpoint verified> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- HTML pages with category/device-type filters and a search control are publicly viewable without login; actual filtering is interactive.
- Individual advisory documents are linked as PDF (verified primary PDF URL). Listing says documents include Security Advisories, Technical Information Letters (TILs), and other product cybersecurity information.
- Email notifications are offered; subscription requirements and delivery mechanism not verified.
- Power Customer Portal is described as authenticated and available only to GE Vernova customers; it may contain specific equipment/site information.
- No machine-readable structured format verified.

**Descarga completa:** UNKNOWN. The public Gas Power page says 'Browse all 91 security documents' at inspection, but no complete archive/export or bulk download is documented or verified. A directly addressable individual PDF was verified. Do not assume all business-unit documents are represented by this listing.

**Sincronización incremental:** UNKNOWN. No official change feed, cursor, delta token, last-modified contract, pagination contract, or API documented/verified. Page offers email alerts, but alert payload/coverage and machine-ingestion terms are UNKNOWN. Do not infer scraping/API behavior.

**Cadencia:** No fixed publication schedule/cadence verified. The advisory page offers email notifications for new advisories; program page describes ongoing vulnerability monitoring and annual review of program effectiveness, not advisory publication frequency.

**Historial y revisiones:** No public revision history/versioning policy verified. Advisory documents may carry issue/date and revision information individually (must inspect each PDF); listing's full historical retention is UNKNOWN. GE Vernova terms state it may modify site content without obligation to update and that historical material may not be current.

**Límites, autenticación y paginación:** Public pages render without sign-in in tested fetch. Gas Power page exposes category and device-type filters, search, alphabetical sorting, and a count of 91 documents; page-size, pagination, rate limits, robots rules, and stable item URLs are UNKNOWN. Steam Power is a distinct listing. Power Customer Portal requires authentication and is limited to GE Vernova customers. No credentials or API access verified.

**Identificadores, productos y versiones:** Example primary advisory is titled Smallworld SWMFS Improper Authentication and identifies CVE-2025-3222; advisory PDFs are product-specific. GE Vernova's public CVD page requests affected product, model/serial, software version and acquisition means. Comprehensive identifier schema, mandatory version fields, CVE coverage, and consistent product/version fields across all businesses are UNKNOWN. GE Vernova states it received CVE Numbering Authority designation in 2025; that does not guarantee every advisory has a CVE.

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED for any republication or commercial use of advisory content. GE Vernova Terms of Use (last updated 2024-07-16) reserve site content to GE Vernova/licensors/content providers and permit access/copy/download/print only for personal, non-commercial use without removing notices; other distribution, publication, derivative works, licensing and sale are expressly prohibited. Treat this content license separately from any software/tool used to collect or process it; no separate open content license for advisories verified. No permission verified for bulk redistribution, republication, commercial use, public mirror, repackaging, or derivative database. Terms prohibit those uses absent permission; obtain written authorization/legal review before. If limited permitted personal/noncommercial copying, retain copyright/trademark/proprietary notices. Site footer claims © 2026 GE Vernova and/or affiliates; PDF example indicates copyright 2026. Do not treat citation/attribution as permission.

**Valor y limitaciones:** Useful primary manufacturer notices across a broad portfolio, with product/device filtering and PDF advisories/TILs; may provide affected products, CVEs, remediation and version scope on a per-document basis. This record intentionally covers the broad source family, not a consolidated API. Only Gas Power and Steam Power listing endpoints and one PDF example were directly verified; GE Vernova security page links additional business-unit advisory destinations (Grid Solutions, Wind, Power Conversion & Storage, Hydro Power, Electrification Software, Nuclear), whose endpoints/content/access were not inspected: REVIEW_REQUIRED. Dynamic listing internals, full corpus, completeness, change history, cadence, automated access rights and content schema remain UNKNOWN.

**Evidencia primaria revisada:**
- <https://www.gevernova.com/security>
- <https://www.gevernova.com/gas-power/products/digital-and-controls/cybersecurity/security-advisories>
- <https://www.gevernova.com/steam-power/services/automation-controls/cyber/security-advisories>
- <https://www.gevernova.com/content/dam/gepower-new/global/en_US/documents/cyber-security/pdfs/SecurityAdvisory_ImproperAuthentication_SWMFS.pdf>
- <https://www.gevernova.com/terms>
- <https://www.gevernova.com/gas-power/products/digital-and-controls/cybersecurity/cybersecurity-program>
- <https://www.gevernova.com/news/press-releases/ge-vernova-receives-cve-numbering-authority-designation>

### 52. CISA ICS Advisories / CSAF (OT)

**Editor/publicador:** Cybersecurity and Infrastructure Security Agency (CISA); CSAF Trusted Provider; includes vendor-originated advisories republished by CISA. **Dominio:** vulnerability_advisories. **Prioridad propuesta por la ficha:** high. **Confianza:** high for feed/provider URLs, public CSAF 2.0 format and scope; medium for sync interpretation; low/UNKNOWN for rate limits and content redistribution rights.

**URL canónica:** <https://www.cisa.gov/news-events/ics-advisories>. **Documentación:** <https://github.com/cisagov/CSAF>.

**Endpoints verificados:**
- <https://www.cisa.gov/sites/default/files/csaf/provider-metadata.json> — endpoint revisado; ver limitaciones en la ficha
- <https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/cisa-csaf-ot-feed-tlp-white.json> — endpoint revisado; ver limitaciones en la ficha
- <https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/cisa-csaf-it-feed-tlp-white.json> — endpoint revisado; ver limitaciones en la ficha
- <https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/VA/white/cisa-csaf-va-feed-tlp-white.json> — endpoint revisado; ver limitaciones en la ficha
- <https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-300-01.json> — endpoint revisado; ver limitaciones en la ficha
- <https://www.cisa.gov/news-events/ics-advisories/icsa-26-300-01> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- CSAF 2.0 JSON documents, linked by a public ROLIE feed JSON file; unauthenticated read access verified.
- Each feed entry links advisory JSON and companion .json.asc signature and .json.sha512 hash. Schema URL: https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json
- Web advisories are human-readable HTML; CISA states CSAF is available alongside new ICS advisories and advisories dating back to 2017.

**Descarga completa:** Individual advisory JSON and ROLIE feed are directly accessible; feed response inspected is ~3.38 MB and was truncated by the research viewer, so full transfer/parsing was not independently verified here. Repository is publicly browsable/cloneable; no claim that repository download is required or a dedicated bulk archive endpoint exists. UNKNOWN whether CISA offers another bulk download mechanism.

**Sincronización incremental:** No delta API documented. ROLIE feed entries have id, published, updated, content.src, and links to JSON/hash/signature; consumer can compare updated timestamps or content hashes by refetching feed and documents. Git history is available through GitHub but no formal synchronization contract verified.

**Cadencia:** UNKNOWN / no fixed publication cadence documented. Feed's updated value changes as content is updated; advisory releases appear on an ongoing basis. CISA reports CSAF availability for every new ICS Advisory and historical advisories dating back to 2017.

**Historial y revisiones:** CSAF entry exposes published and updated dates; example feed indicates an item originally published 2026-10-27 updated 2026-11-12. CISA repository README says republished vendor CSAFs retain original vendor dates and revision history. Human-readable advisory includes Revision History (example ICSA-26-300-01, initial release 2026-10-27). Git commit history may add repository-level provenance; completeness/retention guarantees UNKNOWN.

**Límites, autenticación y paginación:** Feed metadata provides ROLIE feed URLs; no API key/auth required for public reads verified. No pagination protocol, per-request quota, rate limit, SLA, or retention limit documented in reviewed primary sources (UNKNOWN). GitHub/API infrastructure policies may apply; do not treat it as a CISA-specific guaranteed API. Three feeds are distinct (OT, IT, VA); this record intentionally covers OT only.

**Identificadores, productos y versiones:** Advisory IDs such as ICSA-26-300-01; feed entries include vendor/product title. CSAF 2.0 product tree and vulnerability/product status data can encode affected products and versions; human advisory explicitly lists affected product/version, CVEs, vulnerability details, and mitigations. Coverage/normalization quality varies by vendor-republished content; exploit details only as advisory metadata, do not download or execute PoCs.

**Licencia y redistribución:** REVIEW_REQUIRED. CISA advisory pages state the product is subject to CISA Notification and Privacy & Use policy; no blanket content license or explicit permission for bulk republication/commercial redistribution was verified. Repository software license, if present, does not establish a license for advisory CONTENT or third-party vendor CSAFs. Conservative handling: store source URLs, IDs, hashes, minimal extracted factual metadata; link to source; do not republish full texts/data commercially or publicly pending legal review and applicable CISA/vendor terms. Keep CISA/vendor attribution, original advisory IDs, source links, publication/revision dates, and any TLP label; retain/verify .sha512 and .asc when handling documents. Feed labels are TLP:WHITE, but TLP label alone is not a copyright/license grant. Do not imply endorsement. Public/commercial redistribution of full content: REVIEW_REQUIRED; honor each vendor advisory's own terms and CISA page legal notice.

**Valor y limitaciones:** High-value structured OT vulnerability, affected product/version, CVE, mitigation and revision metadata across CISA and participating vendors; machine-readable standard and feed-based discovery enable monitoring. Broad CISA repository also includes IT and vulnerability-advisory feeds, excluded from this OT record. Not a direct manufacturer-only corpus; vendor republication terms/content may differ. No documented guaranteed cadence, pagination, rate limits, or bulk-download SLA verified.

**Evidencia primaria revisada:**
- <https://www.cisa.gov/news-events/ics-advisories>
- <https://www.cisa.gov/news-events/news/transforming-vulnerability-management-cisa-adds-oasis-csaf-20-standard-ics-advisories>
- <https://github.com/cisagov/CSAF>
- <https://raw.githubusercontent.com/cisagov/CSAF/develop/README.md>
- <https://www.cisa.gov/sites/default/files/csaf/provider-metadata.json>
- <https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/cisa-csaf-ot-feed-tlp-white.json>
- <https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-300-01.json>
- <https://www.cisa.gov/news-events/ics-advisories/icsa-26-300-01>
- <https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html>
- <https://www.cisa.gov/privacy-policy>

### 53. Cisco PSIRT / openVuln API

**Editor/publicador:** Cisco Product Security Incident Response Team (PSIRT). **Dominio:** redes y telecomunicaciones; vulnerabilidades y advisories de productos Cisco. **Prioridad propuesta por la ficha:** high para activos Cisco; limitado a advisories Cisco. **Confianza:** Alta para los endpoints/campos/cuotas documentados; UNKNOWN o REVIEW_REQUIRED para descarga total, sincronización de revisiones, cadencia e IP/redistribución de contenido.

**URL canónica:** <https://developer.cisco.com/psirt/>. **Documentación:** <https://developer.cisco.com/docs/psirt/>.

**Endpoints verificados:**
- <Base actual documentada: https://apix.cisco.com/security/advisories/v2 %28OpenAPI oficial indica aplicaciones creadas después del 2023-03-01%29. GET /all/firstpublished?startDate=YYYY-MM-DD&endDate=YYYY-MM-DD; opcionales summaryDetails, productNames, pageIndex, pageSize; evidencia: https://developer.cisco.com/docs/psirt/allfirstpublished/> — endpoint revisado; ver limitaciones en la ficha
- <Ejemplo oficial adicional: GET https://apix.cisco.com/security/advisories/v2/year/2023?pageIndex=1&pageSize=10; evidencia: https://developer.cisco.com/docs/psirt/browsing-sorting-filterting-and-rate-limits/> — endpoint revisado; ver limitaciones en la ficha
- <Hay otros endpoints documentados para consulta por CVE, advisory ID, producto/versión/tiempo. Rutas legadas /security/advisories marcadas para deprecación; URL antigua api.cisco.com indicaba expiración 2023-09-30 para aplicaciones previas. Verificar vigencia antes de implementar.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- REST API; respuesta JSON o XML mediante Accept
- Fichas pueden incluir URLs de advisory HTML, CSAF JSON y CVRF XML
- Requiere cuenta cisco.com registrada, registro de aplicación y Bearer access token (OpenAPI declara JWT); acceso descrito para clientes/partners registrados

**Descarga completa:** UNKNOWN: no se verificó dump bulk/exportación completa. Consultas por endpoints y paginación no equivalen a descarga íntegra garantizada; no inferir scraping.

**Sincronización incremental:** No se verificó feed delta. /all/firstpublished consulta por startDate/endDate sobre primera publicación; los objetos incluyen lastUpdated/version, pero no consta que ese endpoint capture cambios recientes a advisories antiguos. Tratar la sincronización incremental como REVIEW_REQUIRED; la paginación de consultas no equivale a un mecanismo delta y se requiere reconciliación manual hasta verificar un método documentado.

**Cadencia:** UNKNOWN: no se documenta intervalo/frecuencia ni latencia de publicación. Hay mailing list de anuncios/cambios del API; advisories exponen firstPublished y lastUpdated.

**Historial y revisiones:** Los objetos incluyen lastUpdated, version y status. No se verificó endpoint de archivo/snapshot para recuperar revisiones previas; UNKNOWN respecto a retención e historial completo.

**Límites, autenticación y paginación:** Cuenta cisco.com y aplicación registrada; Bearer token/JWT. Paginación pageIndex/pageSize; máximo pageSize 100; sorting no soportado. OpenAPI declara pageIndex máximo 100. Cuotas publicadas por aplicación: 5 llamadas/segundo, 30/minuto, 5000/día; 429 al exceder. Confirmar vigencia de las cuotas antes de operación.

**Identificadores, productos y versiones:** Incluye advisoryId, CVE, Cisco Bug ID, CWE, CVSS, productNames, status, firstPublished, lastUpdated, version, SIR y enlaces de publicación/CSAF/CVRF. Consultas por producto, versión y timeframe están documentadas. Integración Cisco Software Checker cita ASA, FMC, FTD, FXOS, IOS, IOS XE, NX-OS y NX-OS en ACI Mode; no es cobertura exhaustiva de todo Cisco.

**Licencia y redistribución:** REVIEW_REQUIRED, enfoque conservador. La licencia del cliente/código o documentación de GitHub (la referencia OpenAPI enlaza LICENSE.md) no establece por sí sola licencia del contenido de advisories. Los Baseline API Terms Cisco (v1.1; 2026-04-02) regulan uso del API y restringen redistribuir/revender/sublicenciar API o acceso; alcance al contenido de advisories y términos específicos aplicables requieren revisión. No asumir contenido abierto. REVIEW_REQUIRED para almacenar, publicar, redistribuir o uso comercial de contenido en bloque; no sublicenciar acceso a API ni ofrecer integración sustancialmente similar sin validar términos/permisos. Atribuir Cisco y preservar URL fuente/fecha/version es prudente pero no concede derechos. Baseline API Terms prohíben uso de contenido accesible vía API como datos de entrenamiento de IA sin autorización expresa por escrito. Separar derechos de contenido de licencia del cliente/software.

**Valor y limitaciones:** Fuente primaria de advisories de seguridad de Cisco, útil para inventario y correlación de productos Cisco mediante CVE/bug/versiones y enlaces CSAF. No es feed universal de telecom; descarga completa, cadencia, archivo histórico y derechos de republicación no quedan demostrados.

**Evidencia primaria revisada:**
- <https://developer.cisco.com/psirt/>
- <https://developer.cisco.com/docs/psirt/>
- <https://developer.cisco.com/docs/psirt/getting-started/>
- <https://developer.cisco.com/docs/psirt/authentication/>
- <https://developer.cisco.com/docs/psirt/browsing-sorting-filterting-and-rate-limits/>
- <https://developer.cisco.com/docs/psirt/allfirstpublished/>
- <https://sec.cloudapps.cisco.com/security/center/resources/openvulnapi>
- <https://github.com/CiscoPSIRT/openVulnAPI>
- <https://github.com/CiscoPSIRT/openVulnAPI/blob/master/LICENSE.md>
- <https://www.cisco.com/c/dam/en_us/about/doing_business/legal/supplemental-terms/Baseline-API-Terms.pdf>

### 54. Juniper Security Advisories (JSA)

**Editor/publicador:** Juniper Networks, Inc.. **Dominio:** redes y telecomunicaciones; vulnerabilidades de productos Juniper Networks. **Prioridad propuesta por la ficha:** high para cobertura de seguridad de productos Juniper; integración automatizada condicionada a verificar feed y permiso/licencia. **Confianza:** media en identidad/editor y naturaleza del portal; baja en interfaz de sincronización, exhaustividad, cadencia e historial por barreras de extracción y documentación no accesible. Revisión: 2026-11-14.

**URL canónica:** <https://supportportal.juniper.net/s/knowledge>. **Documentación:** <https://supportportal.juniper.net/s/article/How-can-I-get-an-RSS-feed-of-Knowledge-Base-Security-Advisory-and-Technical-Bulletin-articles>.

**Endpoints verificados:**
- <https://supportportal.juniper.net/s/knowledge %28portal público; clasifica Security Advisories %28JSA%29, alertas de seguridad, vulnerabilidades y avisos%29> — endpoint revisado; ver limitaciones en la ficha
- <UNKNOWN: URL exacta del feed RSS no pudo verificarse en contenido primario accesible> — endpoint revisado; ver limitaciones en la ficha
- <No se verificó endpoint API, exportación masiva ni endpoint descargable; no inferirlos.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Fichas web HTML en portal oficial; la extracción automatizada encontró error de componente en ejemplos de fichas.
- El portal lista una sección RSS para Security Advisories, pero URL, formato de payload y método exacto de suscripción son UNKNOWN en evidencia accesible.
- Acceso visible a la sección pública sin inicio de sesión; portal indica login para mostrar más resultados de Knowledge Base. Alcance completo de fichas JSA versus login: UNKNOWN.

**Descarga completa:** UNKNOWN. No se encontró/documentó descarga completa, snapshot, dump ni endpoint de exportación. No asumir que RSS equivale a archivo completo.

**Sincronización incremental:** RSS está indicado como opción en portal/KB oficial; endpoint, cobertura, contenido, delta, cursor, límites y semántica de actualización no verificables. Sin API/scraping no documentado.

**Cadencia:** UNKNOWN como cadencia contractual o schedule del feed. Existe un ejemplo oficial de boletín fechado 2026-10-14; evidencia de publicaciones en diferentes fechas no define periodicidad.

**Historial y revisiones:** Fichas individuales y artículos de años distintos aparecen en el portal. Política de retención, historial de revisiones, changelog/versiones previas y estabilidad de identificadores: UNKNOWN.

**Límites, autenticación y paginación:** Portal informa que hay que iniciar sesión para mostrar más resultados de Knowledge Base; no se verificó el umbral ni si aplica a todos los JSA. Paginación, rate limits, autenticación RSS y límites del feed: UNKNOWN.

**Identificadores, productos y versiones:** Las fichas pueden presentar CVE, CVSS, producto y versiones afectadas/corregidas; el boletín oficial de ejemplo refiere Juniper Cloud-Native Router y release 26.2. Esquema obligatorio y disponibilidad por advisory no verificados. JSA/fecha aparecen en títulos de algunos artículos; formato universal UNKNOWN.

**Licencia y redistribución:** Conservador: contenido propiedad de Juniper o sus proveedores y sujeto a copyright. El aviso legal permite usar el sitio como recurso, pero prohíbe otros usos, incluida reproducción, modificación, distribución, transmisión y republicación. No tratar el software cliente ni sus licencias como licencia del contenido. Uso de metadatos mínimos de enlace/identificación: REVIEW_REQUIRED; obtener permiso/licencia para redistribución del contenido. Atribuir a Juniper Networks, Inc. y enlazar a la ficha original si se usa contenido permitido; atribución no sustituye permiso. No republicar, redistribuir, comercializar ni publicar texto/copia del contenido sin autorización expresa. Retener solo metadatos mínimos requiere revisión legal. Aviso legal no establece licencia abierta.

**Valor y limitaciones:** Fuente primaria útil para avisos de vulnerabilidad de productos Juniper, identificadores CVE/CVSS, alcance por producto/versión y mitigaciones publicadas. Amplia familia de Security Advisories, no un dataset de vulnerabilidades genérico; incluye avisos y boletines de múltiples líneas. El portal mezcla Knowledge Base/TSB/JSA y puede exigir login para más resultados. Sin descarga completa/API/delta verificados; no presumir scraping ni cobertura exhaustiva. No ejecutar ni descargar PoCs; almacenar referencias de explotación solo como metadata.

**Evidencia primaria revisada:**
- <https://supportportal.juniper.net/s/knowledge>
- <https://supportportal.juniper.net/s/article/How-can-I-get-an-RSS-feed-of-Knowledge-Base-Security-Advisory-and-Technical-Bulletin-articles>
- <https://supportportal.juniper.net/s/article/2026-10-Security-Bulletin-Juniper-Cloud-Native-Router-Multiple-vulnerabilities-resolved-in-26-2-release>
- <https://www.juniper.net/us/en/legal-notices.html>

### 55. Fortinet PSIRT Advisories

**Editor/publicador:** Fortinet Product Security Incident Response Team (PSIRT) / FortiGuard Labs. **Dominio:** networking_telecommunications. **Prioridad propuesta por la ficha:** high. **Confianza:** high for official pages, RSS URL, cadence and legal terms; medium for available per-advisory formats; unknown for full corpus, file endpoints, limits and machine-sync semantics.

**URL canónica:** <https://www.fortiguard.com/psirt>. **Documentación:** <https://www.fortiguard.com/psirt_policy>.

**Endpoints verificados:**
- <https://www.fortiguard.com/psirt %28advisory index; browsable HTML%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.fortiguard.com/psirt/{FG-IR-ID} %28individual advisory HTML; pattern evidenced by official advisory FG-IR-26-227%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.fortiguard.com/rss/ir.xml %28official PSIRT RSS feed; direct retrieval verified%29> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Public, unauthenticated HTML index/advisories and RSS 2.0 XML verified.
- Individual advisory pages show downloadable CVRF and CSAF; some also show STIX. Specific file URLs, serialization/profile versions, and endpoint parameters UNKNOWN (not inferred).

**Descarga completa:** UNKNOWN. The advisory index and RSS are publicly accessible; no official bulk archive/full-corpus download was verified. RSS retrieval returned a large but truncated response in inspection, not proof of a server-side limit or complete historical corpus.

**Sincronización incremental:** RSS https://www.fortiguard.com/rss/ir.xml is explicitly described as real-time notification feed with links to vulnerabilities. Revised dates appear in feed records. No cursor, delta token, pagination contract, retention window, or guaranteed replay semantics documented; use feed for notification, then fetch canonical advisory pages, not as verified full sync.

**Cadencia:** Fortinet policy and support article state advisories normally publish second Tuesday monthly; critical and certain active-exploitation situations may be out-of-cycle; policy reserves exceptions. RSS is described as real-time. Reviewed 2026-11-14.

**Historial y revisiones:** Feed entries expose 'Revised on' timestamps, and advisory page/index can reflect revisions; sample feed had revisions dated 2026-11-10/13. No versioned revision archive or change-log endpoint confirmed. Preserve fetched snapshots if revision history is needed.

**Límites, autenticación y paginación:** Index, advisory HTML, RSS access verified without login. Account-based PSIRT contact alerts are separately described; not required for public reading. No documented API, page-size limit, pagination, rate limit, authentication requirement for bulk download, or stable machine contract found. Do not infer or scrape undocumented endpoints.

**Identificadores, productos y versiones:** Advisaries use Fortinet identifier FG-IR-YY-NNN and often CVE IDs; records describe vulnerability/CWE, severity/CVSS, affected Fortinet product(s), affected versions and solutions/fixed versions, publication/revision dates, attack vector/authentication and component. Confirm fields vary across advisories; individual page FG-IR-26-227 lists product/version affected and solution data.

**Licencia y redistribución:** Conservative: copyright-protected Fortinet website content. Fortinet legal terms allow copying only for non-commercial use within one's organization (or FortiPartner customer organization) in support of Fortinet products, with copyright/proprietary notices retained; they prohibit public/commercial reproduction, distribution, publication, transmission, modification, and derivative works absent permission. Software-client license is separate and does not grant rights to advisory content. Commercial/public redistribution REVIEW_REQUIRED; obtain written permission or counsel review. Retain Fortinet copyright/proprietary notices and source attribution on permitted internal copies. Do not republish advisory text, package a public/commercial mirror, modify, or create derivative summaries without written permission/legal review. Linking to canonical Fortinet advisory URLs is the conservative alternative; exact applicability of terms to automated feeds/data extraction REVIEW_REQUIRED.

**Valor y limitaciones:** High-value primary vendor vulnerability/remediation intelligence across Fortinet product families. This is one source record covering the PSIRT website, RSS notifications, and per-advisory downloadable formats; their capabilities differ. No verified bulk export/API, sync guarantees, complete historical download, explicit RSS retention, or redistribution license. Do not retrieve or execute exploit/PoC material; exploitation references only as metadata.

**Evidencia primaria revisada:**
- <https://www.fortiguard.com/psirt>
- <https://www.fortiguard.com/psirt_policy>
- <https://www.fortiguard.com/rss/ir.xml>
- <https://www.fortiguard.com/psirt/FG-IR-26-227>
- <https://community.fortinet.com/fortiguard-23/psirt-note-fortinet-psirt-and-monthly-psirt-advisories-94244>
- <https://www.fortinet.com/corporate/about-us/legal>

### 56. Palo Alto Networks Security Advisories

**Editor/publicador:** Palo Alto Networks, Inc.. **Dominio:** redes y telecom. **Prioridad propuesta por la ficha:** high. **Confianza:** medium

**URL canónica:** <https://security.paloaltonetworks.com/>. **Documentación:** <https://security.paloaltonetworks.com/api>.

**Endpoints verificados:**
- <https://security.paloaltonetworks.com/> — portal con lista/filtros
- <https://security.paloaltonetworks.com/json> — JSON estable documentado por el propio portal/API beta; observado como array JSON de advisories
- <https://security.paloaltonetworks.com/CVE-2026-0300> — endpoint de ficha por identificador CVE verificado
- <https://security.paloaltonetworks.com/api> — documentación de API (indica beta); endpoint/subrutas adicionales: UNKNOWN
- <https://security.paloaltonetworks.com/rss> — anunciado como opción RSS desde el sitio, pero no se verificó formato/contenido de respuesta

**Formatos y acceso:**
- HTML público para índice y avisos individuales
- JSON en /json, acceso público sin autenticación observada
- API en /api anunciada como beta; cambios/deprecación posibles
- RSS anunciado en portal; acceso y formato funcionales REVIEW_REQUIRED

**Descarga completa:** La URL /json respondió con un array de numerosos advisories y campos de contenido completos (incluye texto de problema/solución y listas extensas). Es una descarga agregada observable; completitud histórica/total y ausencia de truncamiento del servicio UNKNOWN.

**Sincronización incremental:** UNKNOWN. No se documentan delta, cursor, filtros temporales ni mecanismo de sync en la documentación revisada. No inferir API o scraping; para diseño de actualización hace falta revisión explícita de mecanismo permitido.

**Cadencia:** UNKNOWN/no se halló cadencia fija documentada. La colección observada contiene fechas date y updated por aviso; evidencia de actualización no equivale a garantía de frecuencia.

**Historial y revisiones:** Cada objeto JSON observado tiene ID, date y updated; se desconoce si conserva revisiones previas o solo el estado vigente. Avisos individuales se pueden abrir mediante ID (CVE-… observado). Historial de revisiones y política de retención UNKNOWN.

**Límites, autenticación y paginación:** /json accesible públicamente en lectura sin login observado. Límites de tasa, tamaño máximo, paginación, estabilidad del esquema, SLA y autenticación de API: UNKNOWN. La API está expresamente en beta y puede cambiar funcionalidad/salida o ser retirada; se señala /json como representación más estable.

**Identificadores, productos y versiones:** IDs observados: CVE-YYYY-NNNN y PAN-SA-YYYY-NNNN. JSON incluye severidad/CVSS, título, producto(s), versión(es), affected/fixed, date/updated, campos de descripción/solución y listas relacionadas; avisos HTML pueden incluir CPE y aplicabilidad. Productos variados de la cartera Palo Alto (p. ej., PAN-OS, Prisma Access, GlobalProtect, Cortex); no es un feed limitado a un solo producto.

**Licencia y redistribución:** CONSERVADOR: los términos del sitio conceden licencia limitada, revocable, no transferible, para una copia/uso personal y no comercial interno, salvo acuerdo escrito separado; prohíben modificación o uso comercial, transferencia y reproducción/publicación/distribución sin permiso escrito previo. Los términos citan contenido del sitio en general; no se halló licencia independiente para el texto/datos de advisories. El software cliente y software descargable se rigen por términos propios/EULA, separados del contenido del aviso. No asumir permiso de redistribución, republicación, uso comercial, almacenamiento público ni atribución como sustituto de permiso. Obtener consentimiento escrito/validación legal de Palo Alto Networks antes de redistribuir/publicar o explotar comercialmente contenido; preservar avisos de copyright si uso autorizado. Derechos/condiciones específicas del feed/API REVIEW_REQUIRED.

**Valor y limitaciones:** Fuente primaria para avisos del propio fabricante, severidad, impacto, productos/versiones afectadas y corregidas, mitigaciones y estado de explotación (metadata). Scope amplio de productos; el contenido puede cambiar y API beta. No descargar/ejecutar PoCs ni código: investigación restringida a metadata. No se verificó licencia de datos separada, historial completo, paginación ni cadencia.

**Evidencia primaria revisada:**
- <https://security.paloaltonetworks.com/>
- <https://security.paloaltonetworks.com/api>
- <https://security.paloaltonetworks.com/json>
- <https://security.paloaltonetworks.com/CVE-2026-0300>
- <https://www.paloaltonetworks.com/legal-notices/terms-of-use>

### 57. Check Point Security Advisories (vendor product/security advisories)

**Editor/publicador:** Check Point Software Technologies Ltd.. **Dominio:** redes y telecom; ciberseguridad de productos Check Point. **Prioridad propuesta por la ficha:** high (relevancia directa del proveedor; automatización condicionada a permiso). **Confianza:** media: portal, campos visibles, términos y comunicación sobre RSS verificados en fuentes Check Point; detalles técnicos de CSV/API/sync y derechos de reutilización no verificados.

**URL canónica:** <https://support.checkpoint.com/security-advisories>. **Documentación:** <https://support.checkpoint.com/security-advisories>.

**Endpoints verificados:**
- <https://support.checkpoint.com/security-advisories> — landing page oficial; presenta tabla, búsqueda/filtros y Export to CSV en la interfaz; endpoint de backend/API UNKNOWN; export URL/método UNKNOWN.
- <https://advisories.checkpoint.com/advisories/> — archivo oficial diferente, principalmente Threat Intelligence Vulnerability; no asumir que sea el mismo conjunto ni endpoint de Security Advisories.

**Formatos y acceso:**
- HTML de portal con filtros Severity, CVSS, Product y Published Date; tabla incluye Check Point Severity, Summary, CVSS, Published, Updated; acceso web verificado sin autenticación en la lectura realizada.
- La interfaz del portal ofrece ‘Export to CSV’; archivo/descarga observado como función de UI, formato anunciado CSV; ruta, esquema/campos completos y descarga integral no verificados.
- RSS de la plataforma SecureKnowledge nueva: no soportado según respuesta de empleado/moderador de comunidad oficial; no se encontró feed vigente específico para este portal.
- No inferir ni utilizar API, scraping ni endpoints no documentados.

**Descarga completa:** UNKNOWN. La UI muestra 161 advisories y paginación 1–10 con Previous/Next; existe Export to CSV en pantalla, pero no se comprobó si exporta todos los registros, solo resultados filtrados o página actual. No se validó descarga completa de la colección.

**Sincronización incremental:** UNKNOWN/no verificado. La tabla expone fechas Published y Updated y filtros, pero no se documentan deltas, cursor, webhooks ni feed. El export CSV no prueba soporte de sincronización incremental.

**Cadencia:** UNKNOWN para cadencia de publicación de avisos. La página de suscripción independiente anuncia newsletter de IPS semanal y mensual, disponible para clientes Check Point, con confirmación por correo y baja; no equivale a cadencia del portal de advisories: https://advisories.checkpoint.com/security-advisories-subscription/

**Historial y revisiones:** El portal expone Published y Updated; revisión histórica/versionado de contenido, changelog o snapshots: UNKNOWN. Una fecha Updated distinta puede indicar modificación, pero no se verificó historial de revisiones por aviso.

**Límites, autenticación y paginación:** La página inspeccionada declara 161 resultados y muestra 1–10 con Previous/Next (snapshot consultado durante revisión; cifras cambian). Filtros visibles por severidad, rango CVSS, producto y rango Published Date. La vista recuperada fue accesible sin login; política universal de acceso y posibles controles por sesión no verificados. Límites de tasa, máximo CSV, paginación técnica y autenticación para export/API: UNKNOWN.

**Identificadores, productos y versiones:** Los registros de ejemplo tienen CVE-YYYY-NNNNN, título/resumen, severidad Check Point, CVSS y fechas Published/Updated. Productos se ofrecen como filtro, pero lista completa y esquema/identificadores internos no verificados. Versiones afectadas/corregidas por producto: no verificadas como campos sistemáticos; consultar cada aviso individual. No se obtuvo una ficha de producto/versión específica en esta revisión.

**Licencia y redistribución:** Conservador: no redistribuir ni republicar el contenido. Los términos generales del sitio conceden uso informativo y no comercial limitado; reservan derechos de propiedad intelectual y prohíben reproducir por cualquier medio sin permiso escrito. No es una licencia abierta. El uso de software/herramientas cliente se rige por EULA aplicable y es distinto de la licencia del contenido. Confirmar alcance específico con Check Point; REVIEW_REQUIRED para cualquier reutilización de corpus/datos. Los términos prohíben herramientas automatizadas, scripts, robots, spiders o scrapers para acceder/minar/extraer sin consentimiento escrito previo; restringen uso comercial, modificación, espejo/frame y reproducción sin permiso previo. Atribución por sí sola no concede permiso. No se verificó autorización para redistribución comercial, publicación de copias/datasets ni uso automatizado: REVIEW_REQUIRED; solicitar permiso escrito antes de ingestión automatizada o republicación.

**Valor y limitaciones:** Fuente primaria relevante para vulnerabilidades que afectan productos Check Point, con CVE, severidad, CVSS, resumen y fechas, filtros y export anunciado. Mantener ficha limitada al portal Security Advisories, no mezclar con el archivo Threat Intelligence Vulnerability ni newsletter IPS. La prohibición expresa de extracción automatizada hace que integración automatizada quede bloqueada salvo consentimiento escrito; completitud CSV e historial UNKNOWN. No ejecutar/descargar PoC ni código; solo metadatos.

**Evidencia primaria revisada:**
- <https://support.checkpoint.com/security-advisories>
- <https://advisories.checkpoint.com/advisories/>
- <https://advisories.checkpoint.com/security-advisories-subscription/>
- <https://www.checkpoint.com/privacy/terms/>
- <https://community.checkpoint.com/t5/General-Topics/RSS-feed-for-checkpoint-com-is-not-working-any-more/td-p/186650>

### 58. Huawei PSIRT Security Advisories (carrier/enterprise network & telecom scope)

**Editor/publicador:** Huawei Product Security Incident Response Team (Huawei Technologies Co., Ltd.). **Dominio:** Network and telecommunications product vulnerability advisories. **Prioridad propuesta por la ficha:** high. **Confianza:** medium (official policies and sample page verified; machine-readable service endpoint, download artifacts, limits, and bulk/history behavior not verified)

**URL canónica:** <https://www.huawei.com/en/psirt/all-bulletins>. **Documentación:** <https://www.huawei.com/en/psirt/vul-response-process>.

**Endpoints verificados:**
- <https://www.huawei.com/en/psirt> — endpoint revisado; ver limitaciones en la ficha
- <https://www.huawei.com/en/psirt/all-bulletins> — endpoint revisado; ver limitaciones en la ficha
- <https://www.huawei.com/en/psirt/vul-response-process> — endpoint revisado; ver limitaciones en la ficha
- <https://www.huawei.com/en/psirt/security-advisories/2021/huawei-sa-20211020-01-outofwrite-en> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- HTML advisory pages publicly readable in browser; no authentication observed on inspected example.
- Huawei states SA downloadable content is offered in CVRF and CSAF; since June 2024 SAs released based on CSAF v2.0. Exact machine-readable download URLs/endpoints were not verified.
- Do not infer RSS/API/scraping routes: RSS page only describes timely acquisition, but feed URL was not exposed in fetched page.
- The catalog/all-bulletins HTML view was reachable but rendered without entries in the text extraction; no pagination/search contract verified.

**Descarga completa:** UNKNOWN: no official complete archive/bulk download was verified. Individual HTML advisory pages can be opened; Huawei says downloadable CVRF and CSAF material is available for SAs, but direct artifact URL, coverage/completeness and access conditions need verification.

**Sincronización incremental:** Huawei documents a machine-to-machine interface based on CSAF for vulnerability information. Exact base URL, discovery metadata, filters, delta semantics, pagination, retention, authentication and rate limits are UNKNOWN; implementation must await documentation/permission rather than infer or scrape.

**Cadencia:** Documented: SAs routinely published on Wednesdays, with out-of-schedule publication possible for high-risk vulnerabilities and coordinated third-party disclosures. Notice says high-risk third-party findings receive SN within 24 hours of confirmation. Cadence is policy, not a guarantee of every product/domain record.

**Historial y revisiones:** Individual advisory example has SA identifier, initial release date, last release date, and explicit version history (example V1.0 2021-10-20; V1.1 2022-05-23, update to software versions/fixes). Historic coverage/retention and revision feed unavailable/UNKNOWN.

**Límites, autenticación y paginación:** No login observed for inspected PSIRT pages; advisory artifacts may have different access rules (UNKNOWN). Limits, pagination, quotas and authentication for CSAF machine-to-machine interface UNKNOWN. Huawei legal terms prohibit unauthorized access, excessive load and obtaining/copying/monitoring content by means not purposely available; do not implement scraping or speculate endpoints.

**Identificadores, productos y versiones:** Example advisory uses SA No huawei-sa-20211020-01-outofwrite; lists named models/modules, affected versions and resolved versions/patches; severity, CVSSv3 base/temporal scores and narrative impact/conditions. CVE identifiers may appear where assigned, but no universal field/identifier completeness verified. Advisories may cover carrier and enterprise products as well as other Huawei business lines.

**Licencia y redistribución:** Conservative: Huawei site content is copyrighted by Huawei or licensors unless stated otherwise. Terms state no content may be reproduced, modified, distributed, copied, mirrored, stored in retrieval systems or otherwise used without prior written consent. No open content license verified. This restriction concerns advisory/site content; software client/code licensing is separate and no client license is implied. Do not republish, mirror, redistribute, embed full text/data, or use commercially without prior written consent from Huawei/rightsholder; attribution alone does not grant rights. Link to canonical source pages where permitted. Commercial/publication reuse and derived datasets: REVIEW_REQUIRED with Huawei/legal. Respect web terms; no automated collection except documented/authorized interface.

**Valor y limitaciones:** Primary vendor source for vulnerability impact, severity, remediation and product/version applicability, useful for Huawei carrier/enterprise networking and telecom inventory. Broad PSIRT scope spans business units; this single record limits intended scope to network/telecom advisories. Machine-readable format is documented, but direct CSAF endpoints and complete-download behavior are unverified; do not conflate consumer monthly bulletins, cloud, EulerOS or other separate disclosure channels.

**Evidencia primaria revisada:**
- <https://www.huawei.com/en/psirt>
- <https://www.huawei.com/en/psirt/all-bulletins>
- <https://www.huawei.com/en/psirt/vul-response-process>
- <https://www.huawei.com/en/psirt/security-advisories/2021/huawei-sa-20211020-01-outofwrite-en>
- <https://www.huawei.com/en/legal>
- <https://www.huawei.com/en/rss-feeds>
- <https://securitybulletin.huawei.com/>

### 59. Nokia Product Security Advisories (PSIRT)

**Editor/publicador:** Nokia; Nokia Product Security Incident Response Team (PSIRT). **Dominio:** security advisories; networking and telecommunications products. **Prioridad propuesta por la ficha:** high. **Confianza:** alta para URL oficial, HTML y campos mostrados; baja/desconocida para descarga masiva, feed/API, límites y licencia de reutilización.

**URL canónica:** <https://www.nokia.com/we-are-nokia/security/product-security-advisory/>. **Documentación:** <https://www.nokia.com/we-are-nokia/security/products/>.

**Endpoints verificados:**
- <https://www.nokia.com/we-are-nokia/security/product-security-advisory/> — listado oficial HTML
- <https://www.nokia.com/we-are-nokia/security/product-security-advisory/cve-2025-9912/> — ejemplo de aviso HTML por CVE; patrón individual observado, no API documentada

**Formatos y acceso:**
- HTML público en navegador; listado con CVE, synopsis y fecha de publicación.
- Avisos individuales HTML con descripción, CVSS, productos/versiones afectados, mitigación y referencias según el ejemplo abierto.
- JSON, XML, CSV, STIX, RSS/feed oficial y API: UNKNOWN; no asumirlos.

**Descarga completa:** No se encontró opción oficial documentada de exportación/descarga completa en la página consultada. Listado accesible por web; alcance total y disponibilidad de descarga masiva: UNKNOWN. No hacer scraping como sustituto sin permiso/documentación.

**Sincronización incremental:** No se encontró interfaz oficial de deltas, cursor, filtros ni mecanismo de sincronización. UNKNOWN; no inferir API ni scraping. La página individual presenta fecha de publicación y última actualización.

**Cadencia:** Nokia indica que publica avisos en respuesta a divulgación responsable o eventos de atención pública significativa; señala que son actualizados regularmente. Intervalo/SLA/cadencia fija: UNKNOWN.

**Historial y revisiones:** Avisos individuales muestran Public disclosure y Last updated (ver CVE-2025-9912: ambas 27-05-2026). Historial de revisiones/versiones anteriores o changelog: UNKNOWN; la fecha visible no garantiza acceso a versiones previas.

**Límites, autenticación y paginación:** Páginas consultadas son accesibles públicamente sin autenticación. Autenticación, rate limits, paginación, límites de consulta/descarga: UNKNOWN. No se observó documentación de dichos controles. El soporte de clientes afectados se tramita por Nokia Customer Support.

**Identificadores, productos y versiones:** El listado vincula CVE, synopsis y fecha de publicación. Avisos detallados pueden especificar tipo, vector/puntuación CVSS, productos, versiones afectadas, plataformas y releases corregidas; por ejemplo CVE-2025-9912 indica Nokia SR Linux y versiones/release. La guía CVD dice que las asignaciones siguen reglas CNA de CVE.

**Licencia y redistribución:** Conservador: derechos/licencia de reutilización del CONTENIDO de avisos no verificados; tratar texto, tablas y metadatos editoriales como contenido protegido por derechos de Nokia y no asumir licencia abierta. El software cliente/herramientas de recolección, si se desarrollase, es un objeto de licencia separado; aquí no se propone ni descarga código. REVIEW_REQUIRED para reutilización más allá de enlaces y referencias mínimas. Atribuir a Nokia PSIRT y enlazar el aviso original; preferir conservar CVE, título, fecha y URL como metadatos breves, evitando copiar texto completo. Redistribución, republicación, uso comercial, indexación pública de contenido íntegro y licencia: REVIEW_REQUIRED; verificar Nokia Terms of Use/derechos o conseguir autorización antes de republicar. No se verificó permiso de redistribución.

**Valor y limitaciones:** Fuente primaria del fabricante para vulnerabilidades que Nokia decide divulgar sobre múltiples productos de red/telecom. No es un inventario exhaustivo de vulnerabilidades, inventario de producto ni servicio de datos estructurados; Nokia define publicación según divulgación responsable/atención pública. Una ficha limita el alcance al portal agregado; avisos abarcan productos diversos y pueden tener campos distintos.

**Evidencia primaria revisada:**
- <https://www.nokia.com/we-are-nokia/security/product-security-advisory/>
- <https://www.nokia.com/we-are-nokia/security/product-security-advisory/cve-2025-9912/>
- <https://www.nokia.com/we-are-nokia/security/products/>
- <https://www.nokia.com/terms/>

### 60. Ericsson Security Bulletins and Notices

**Editor/publicador:** Telefonaktiebolaget LM Ericsson (Ericsson PSIRT). **Dominio:** redes y telecomunicaciones; seguridad de productos Ericsson. **Prioridad propuesta por la ficha:** high. **Confianza:** medium: confirmado por páginas oficiales Ericsson para propósito, campos generales, publicación condicional y términos generales; descarga completa, estructura técnica y sincronización permanecen UNKNOWN.

**URL canónica:** <https://www.ericsson.com/en/about-us/security/security-bulletins>. **Documentación:** <https://www.ericsson.com/en/about-us/security/psirt>.

**Endpoints verificados:**
- <https://www.ericsson.com/en/about-us/security/security-bulletins> — página pública oficial; publica tabla/lista de Product Security Bulletins and Notices.
- <https://www.ericsson.com/en/about-us/security/ericsson-product-security-and-vulnerability-disclosure-policy> — política oficial de divulgación y contenido previsto del boletín.
- <No se verificó ni se infiere una API, RSS, endpoint de datos separado o URL estable de descarga masiva.> — endpoint revisado; ver limitaciones en la ficha
- <La extracción de la página pública no expuso los registros de la tabla ni enlaces individuales; enumeración de endpoints individuales: UNKNOWN.> — endpoint revisado; ver limitaciones en la ficha
- <El acceso directo automatizado al dominio recibió HTTP 403/CAPTCHA en la comprobación independiente; la página pública es accesible mediante extracción web, pero la descarga automatizada completa no se pudo verificar.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Página HTML con tabla de boletines/notices según descripción visible de Ericsson.
- Los boletines individuales se abren mediante enlaces de título, según la página; formatos de archivo/campos descargables adicionales: UNKNOWN.
- Acceso público a la página sin autenticación aparente; acceso a documentos individuales/descarga completa sin autenticación: UNKNOWN.

**Descarga completa:** UNKNOWN. No se halló documentación oficial de descarga completa, archivo comprimido, exportación o snapshot. No asumir que la tabla o documentos pueden descargarse de forma masiva.

**Sincronización incremental:** UNKNOWN. No se documentan delta, cursor, API, feed, fecha de modificación para sincronización ni mecanismo incremental. No inferir scraping.

**Cadencia:** No se documenta una cadencia fija. La política indica publicación cuando la vulnerabilidad reportada está resuelta y hay solución disponible; cuando Ericsson asigna CVE, publicará el CVE y boletín público.

**Historial y revisiones:** La lista se describe como boletines/notices publicados, pero no se documenta retención histórica, versiones/revisiones de boletines, changelog ni política de reemplazo. Historial completo: UNKNOWN.

**Límites, autenticación y paginación:** Límites de consulta, autenticación, rate limits y paginación: UNKNOWN. La página declara una tabla/lista, pero no se verifica su paginación ni acceso completo automatizado. La descarga HTTP independiente fue bloqueada por CAPTCHA/403; no convertirlo en supuesto de política de acceso.

**Identificadores, productos y versiones:** La política dice que los boletines incluyen breve descripción, evaluación de severidad CVSS, CVE y, si corresponde, productos/versiones afectados y guía de mitigación. Ericsson asigna CVE en el alcance descrito en su política. Esquema/identificador propio de boletín y obligatoriedad universal de campos: UNKNOWN.

**Licencia y redistribución:** La página legal general autoriza ver, copiar, imprimir y distribuir documentos del servidor solo para uso personal, no comercial e informativo, con referencia a Ericsson, salvo aviso legal distinto. No se verificó licencia abierta ni permiso comercial; tratar el contenido como derechos reservados con reutilización limitada a esos términos. No confundir con licencias del software afectado o del cliente de ingesta. No redistribuir comercialmente ni publicar copias completas sin permiso/licencia explícita. La autorización general de Ericsson permite distribución únicamente en uso personal, no comercial e informativo y con atribución a Ericsson, salvo aviso específico diferente. Atribuir a Ericsson y enlazar el documento original; condiciones de redistribución de cada boletín: revisar aviso individual (UNKNOWN).

**Valor y limitaciones:** Fuente primaria de vulnerabilidades de productos y servicios Ericsson; relevante para redes/telecom. La política documenta CVE, CVSS, descripción, productos/versiones afectados cuando aplicable y remediación. Registro limitado a una página índice de boletines/notices; no equivale a todos los advisories de telecom ni a feeds CVE. No se verifican endpoint estructurado, cobertura exhaustiva, formatos de exportación, revisiones ni sincronización. No ejecutar ni descargar PoCs; referencias de explotación solo como metadata si aparecieran en boletines.

**Evidencia primaria revisada:**
- <https://www.ericsson.com/en/about-us/security/security-bulletins>
- <https://www.ericsson.com/en/about-us/security/psirt>
- <https://www.ericsson.com/en/about-us/security/ericsson-product-security-and-vulnerability-disclosure-policy>
- <https://www.ericsson.com/en/legal>
- <https://www.ericsson.com/en/news/2024/1/ericsson-authorized-as-cve-numbering-authority>

### 61. MikroTik Security advisories (RouterOS / dispositivos MikroTik)

**Editor/publicador:** SIA Mikrotīkls (MikroTik). **Dominio:** redes y telecomunicaciones. **Prioridad propuesta por la ficha:** high. **Confianza:** medium-high para página HTML, editor y datos de advisories; baja para automatización/feed, límites y derechos de reutilización.

**URL canónica:** <https://mikrotik.com/supportsec>. **Documentación:** <https://mikrotik.com/supportsec>.

**Endpoints verificados:**
- <https://mikrotik.com/supportsec %28página índice con advisories integrados%29> — endpoint revisado; ver limitaciones en la ficha
- <https://mikrotik.com/supportsec/cve-2024-54772 %28ejemplo de ficha individual oficial%29> — endpoint revisado; ver limitaciones en la ficha
- <https://blog.mikrotik.com/rss/?cat=security> — UNKNOWN como feed utilizable: el intento de lectura no verificó respuesta RSS/XML diferenciada; no implementar basado en esta URL

**Formatos y acceso:**
- HTML público por HTTPS; página índice y páginas de advisories accesibles sin autenticación observada.
- No se verificó API pública, JSON, exportación estructurada ni especificación de feed de advisories.
- La lectura de páginas desde el navegador/extractor no acredita autorización para extracción automatizada a escala.

**Descarga completa:** UNKNOWN: no se encontró ni verificó descarga completa/exportación de advisories. La página índice permite acceder al contenido HTML expuesto, pero no es equivalente a un archivo íntegro descargable ni se verificó exhaustividad histórica.

**Sincronización incremental:** UNKNOWN: sin mecanismo documentado de delta, cursor, fecha de modificación consultable ni endpoint de sincronización. No inferir scraping/polling como API.

**Cadencia:** No hay cadencia fija documentada verificada. Las fichas se publican/actualizan en fechas individuales; la propia ficha CVE-2024-54772 registra una actualización de contenido en 2026-10-06.

**Historial y revisiones:** La ficha CVE-2024-54772 muestra fecha inicial (2025-02-18) y nota de actualización fechada 2026-10-06. La página de septiembre 2026 declara explícitamente que fue actualizada el 2026-10-06, incorpora CVE y corrige versión de solución. No se verificó historial público completo de revisiones, changelog ni API de versiones.

**Límites, autenticación y paginación:** Acceso HTTP público sin login observado para páginas revisadas; límites de tasa, cuotas, paginación/API y disponibilidad contractual: UNKNOWN. El índice es extenso y el extractor truncó su respuesta, lo cual no demuestra límite del servidor. Sin crawling o scraping inferido.

**Identificadores, productos y versiones:** Las fichas usan identificadores CVE cuando asignados y describen productos/servicios afectados, ramas RouterOS y versiones previas/corregidas (p. ej., CVE-2024-54772: RouterOS antes de 6.49.18 y 7.18). Algunos artículos generales no necesariamente identifican CVE; verificar cada aviso. No se encontró esquema estructurado común.

**Licencia y redistribución:** REVIEW_REQUIRED para reutilización del CONTENIDO de advisories: no se verificó licencia abierta o permiso de redistribución de los textos. La página legal oficial recuperada es un EULA de SOFTWARE y términos de elegibilidad/exportación, no una licencia de contenido web; no extender sus términos al contenido editorial. Disposición conservadora: uso interno de metadatos mínimos y enlaces, sin copiar o republicar textos completos hasta revisión legal/permiso. Atribuir como MikroTik / SIA Mikrotīkls y enlazar la ficha original; no se verificó requisito oficial específico de atribución. Redistribución comercial, republicación, almacenamiento de texto íntegro o publicación derivada: REVIEW_REQUIRED; sin permiso expreso/licencia del contenido verificados, no autorizarlos por defecto. Considerar por separado restricciones de exportación que la página legal aplica a descargas de productos/archivos; no son licencia de advisories.

**Valor y limitaciones:** Fuente primaria para vulnerabilidades de RouterOS: exposición, condiciones, mitigaciones, ramas/versiones afectadas y correcciones; ocasionalmente incluye identificador CVE e historial puntual. No es catálogo CVE universal, no garantiza campos normalizados ni cadencia, y no ofrece interfaz de sincronización verificada. Un registro debe limitarse a esta fuente; no mezclar con CISA/NVD u otras bases como si fueran componentes de MikroTik.

**Evidencia primaria revisada:**
- <https://mikrotik.com/supportsec>
- <https://mikrotik.com/supportsec/cve-2024-54772>
- <https://blog.mikrotik.com/rss/?cat=security>
- <https://mikrotik.com/software/legal>
- <https://mikrotik.com/aboutus>

### 62. Ubiquiti Security Advisory Bulletins

**Editor/publicador:** Ubiquiti Inc. (UI-Team publica los boletines). **Dominio:** redes y telecomunicaciones; ciberseguridad de productos Ubiquiti. **Prioridad propuesta por la ficha:** high. **Confianza:** media: página oficial primaria examinada y campos concretos verificados; interfaz completa del índice, cobertura histórica, límites y derechos de redistribución no quedan establecidos.

**URL canónica:** <https://community.ui.com/RELEASES>. **Documentación:** <https://help.ui.com/hc/en-us/sections/9189667713943-Advisory-Notices>.

**Endpoints verificados:**
- <https://community.ui.com/RELEASES> — sección Releases de la comunidad; navegación visible solo parcialmente vía extracción textual
- <https://community.ui.com/releases/Security-Advisory-Bulletin-062-062/c29719c0-405e-4d4a-8f26-e343e99f931b> — boletín primario inspeccionado, Bulletin 062
- <https://help.ui.com/hc/en-us/sections/9189667713943-Advisory-Notices> — la sección denominada Advisory Notices no enumera esos boletines de seguridad en el contenido extraído

**Formatos y acceso:**
- Páginas HTML públicas legibles sin autenticación observada; el bulletin 062 se extrajo como texto de la página de comunidad.
- Campos observados en bulletin: número/título, fecha Published, Updated, Version, Revision, resumen, producto/versiones afectadas, mitigación, severidad/CVSS, CVE y enlaces de referencia.
- Formato descargable estructurado, RSS/Atom, JSON, CSV, API documentada, endpoint de listado dedicado a advisories: UNKNOWN.
- No se verificó descarga de archivo ni se descargó contenido ejecutable/PoC.

**Descarga completa:** UNKNOWN. Se verificó lectura completa de una página individual (Bulletin 062), no una exportación completa de la colección ni un mecanismo de descarga masiva.

**Sincronización incremental:** UNKNOWN. No se documentan ni verifican feed, API, cursor, delta, fechas de modificación consultables o mecanismo incremental; no inferir scraping como interfaz soportada.

**Cadencia:** UNKNOWN; el bulletin consultado muestra Published: 18 marzo 2026 y Updated: 21 marzo 2026. Estos ejemplos no establecen cadencia periódica.

**Historial y revisiones:** El bulletin 062 declara Version/Revision 1.1 y Published/Updated; el cuerpo indica que se añadió una tercera vulnerabilidad. La página muestra sección Version history, pero no se verificó acceso exhaustivo ni mecanismo estable para revisar todas las revisiones. Retención/historial global: UNKNOWN.

**Límites, autenticación y paginación:** Autenticación: no observada para la página individual consultada; requisitos para consultar índices completos UNKNOWN. Paginación, límites de tasa, límites de descarga y parámetros de consulta: UNKNOWN. Releases puede incluir otras clases de publicaciones, por lo que no es un catálogo exclusivo de advisories.

**Identificadores, productos y versiones:** Identificador visible: número secuencial del boletín (p. ej. 062) y UUID en URL. Observados CVE-2026-22557, CVE-2026-22558 y CVE-2026-22559; CVSS 3.1; productos y versiones afectadas/mitigadas nombrados en el bulletin 062 (UniFi Network Application, UniFi Express y UniFi Network Server). Cobertura completa de productos UNKNOWN.

**Licencia y redistribución:** Conservador: contenido copyright de Ubiquiti/licenciantes; los Términos declaran la propiedad intelectual de Services y Content de Ubiquiti/licenciantes y conceden solo licencia limitada de uso. No se verificó una licencia abierta específica para los boletines. No confundir la licencia del software/producto descrito con la licencia del texto del advisory. Los Términos revisados no acreditan permiso general para republicar o redistribuir boletines a terceros ni para uso comercial/publicación de copias. Atribuir a Ubiquiti y enlazar la fuente primaria; no republicar texto completo, imágenes ni marcas sin permiso/revisión legal. Los términos de User Submissions regulan aportes de usuarios y no convierten el contenido editorial de Ubiquiti en contenido abierto. REVIEW_REQUIRED antes de redistribución comercial, publicación de texto sustancial o republicación automatizada.

**Valor y limitaciones:** Fuente primaria útil para aviso de vulnerabilidad, productos/versiones afectados, mitigaciones, CVE, CVSS y revisiones de boletines. Grupo amplio: se registra la colección de Security Advisory Bulletins en Releases, no otros avisos o todos los contenidos de comunidad. No hay API/feed/descarga completa/cadencia confirmados; la sección Help titulada Advisory Notices resulta distinta y no lista los boletines en el contenido inspeccionado. Solo metadata de explotación; no se buscaron ni descargaron PoCs.

**Evidencia primaria revisada:**
- <https://community.ui.com/releases/Security-Advisory-Bulletin-062-062/c29719c0-405e-4d4a-8f26-e343e99f931b>
- <https://community.ui.com/RELEASES>
- <https://help.ui.com/hc/en-us/sections/9189667713943-Advisory-Notices>
- <https://www.ui.com/legal/termsofservice>

### 63. TP-Link networking security advisories

**Editor/publicador:** TP-Link Systems Inc. / TP-Link (publisher attribution on reviewed official pages). **Dominio:** redes y telecomunicaciones. **Prioridad propuesta por la ficha:** medium. **Confianza:** media para existencia, contenido típico y restricciones de términos; baja para capacidades de sincronización, cobertura exhaustiva y cadencia (no documentadas). Revisión 2026-11-14.

**URL canónica:** <https://www.tp-link.com/us/product-security/security-advisory/>. **Documentación:** <https://www.tp-link.com/us/product-security/>.

**Endpoints verificados:**
- <https://www.tp-link.com/us/product-security/security-advisory/> — índice oficial; muestra advisories 1–10 de 139 al revisar.
- <https://www.tp-link.com/us/support/faq/5253/> — ejemplo de ficha individual (FAQ 5253).
- <https://www.tp-link.com/us/support/faq/5101/> — ejemplo adicional (FAQ 5101).

**Formatos y acceso:**
- Páginas HTML públicas; listados convierten a texto/tabla al extraer, fichas de advisory con contenido textual y enlaces a firmware.
- Índice anuncia selección de 10/20/50 ítems por página; formato/exportación de datos estructurados y API oficial: UNKNOWN.
- Sin autenticación observada para las páginas examinadas; autenticación/API de catálogo: UNKNOWN.

**Descarga completa:** UNKNOWN. No se encontró documentación oficial que ofrezca descarga completa/archivo del conjunto; índice web observado muestra 139 artículos y paginación, sin enlace de exportación confirmado.

**Sincronización incremental:** UNKNOWN. No se documenta feed, delta, cursor ni mecanismo de cambios; no inferir API o scraping. Revisión manual de índice/fichas solamente, sujeta a términos.

**Cadencia:** UNKNOWN para publicación de advisories. La política describe acuse/respuesta inicial dentro de 5 días hábiles y remediación típicamente hasta 90 días o más; esos plazos de gestión no establecen una cadencia de actualización pública.

**Historial y revisiones:** La política dice que advisories pueden publicarse y CVE records publicarse/actualizarse cuando corresponda; las fichas examinadas dicen que están sujetas a cambio sin aviso. Historial/versionado o log de revisiones del catálogo: UNKNOWN.

**Límites, autenticación y paginación:** Índice observado informa 1–10 de 139; selector anuncia 10, 20 o 50 ítems/página y control ‘Go to page’. Límite técnico, paginación por endpoint, tasa y autenticación de cualquier interfaz subyacente: UNKNOWN. Términos oficiales prohíben crawling/scraping/spidering y copiar/almacenar porciones significativas; no automatizar sin permiso.

**Identificadores, productos y versiones:** Ejemplo FAQ 5253: CVE-2026-8619, CVSS 4.0, modelos, hardware versions y fixed firmware versions; FAQ 5101: CVE-2026-3294, productos/modelos y versiones afectadas. Las fichas pueden enlazar descargas oficiales de firmware. Cobertura identificadora depende de cada aviso; campos globales/consistencia: UNKNOWN.

**Licencia y redistribución:** Licencia conservadora: derechos reservados/REVIEW_REQUIRED para reutilizar contenido editorial. Términos oficiales de TP-Link limitan el uso al personal no comercial, prohíben otro uso público/comercial o incorporación a otras obras sin consentimiento previo por escrito y exigen licencia reseller/distribution para copiar o redistribuir. La licencia del software cliente/firmware es separada y no concede derechos sobre los textos de advisories; términos/licencia de cada firmware deben revisarse aparte. No asumir permiso de redistribución, republicación, uso comercial, almacenamiento de corpus o publicación de copias. Obtener autorización/licencia escrita de TP-Link para copiar/redistribuir; preservar avisos de copyright/proprietary si autorizado. Se permite como práctica conservadora enlazar a la ficha oficial y mantener metadata factual mínima propia, sujeto a revisión legal/ToS. Atribución requerida si se autoriza copia; forma específica: UNKNOWN.

**Valor y limitaciones:** Fuente primaria de advisories de productos TP-Link, con CVE/CVSS, descripción, modelos, hardware/firmware afectados y correcciones en ejemplos. Es un índice web amplio (139 entradas observadas), no un feed documentado; historial, descarga masiva, API, esquema estable y cadencia no verificados. No representa por sí solo advisories de todos los componentes/marcas/regiones TP-Link; distinguir divisiones y páginas separadas, por ejemplo Omada Networks. Sin código/PoC descargado ni analizado.

**Evidencia primaria revisada:**
- <https://www.tp-link.com/us/product-security/security-advisory/>
- <https://www.tp-link.com/us/product-security/>
- <https://www.tp-link.com/us/support/faq/5253/>
- <https://www.tp-link.com/us/support/faq/5101/>
- <https://www.tp-link.com/us/about-us/privacy/>
- <https://privacy.tp-link.com/web/official/terms-of-use>

### 64. NETGEAR Security Advisories

**Editor/publicador:** NETGEAR, Inc. (Product Security Team). **Dominio:** networking and telecommunications security advisories. **Prioridad propuesta por la ficha:** high. **Confianza:** high for official publisher, publication policy/cadence, and sample advisory fields; low/UNKNOWN for machine access, complete downloads, deltas, limits, revisions, and content reuse rights.

**URL canónica:** <https://www.netgear.com/security/advisories/>. **Documentación:** <https://www.netgear.com/security/product-security/>.

**Endpoints verificados:**
- <https://www.netgear.com/security/advisories/> — official advisories landing page; provides purpose text, but extracted page does not expose archive/API/RSS details.
- <https://www.netgear.com/security/product-security/> — official disclosure policy: advisories published on the landing page; urgent issues as soon as reasonably possible; other issues in monthly security patch update.
- <https://kb.netgear.com/000070958/October-2026-NETGEAR-Security-Advisory> — representative monthly bulletin.
- <https://kb.netgear.com/000070960/NETGEAR-Security-Advisory-for-PHP2Shell-Vulnerabilities> — individual issue advisory, potentially separately updated.
- <https://www.cve.org/CVERecord?id=CVE-2026-11731> — CVE record example, separate CVE service, not an advisory-feed endpoint.

**Formatos y acceso:**
- Human-readable HTML pages; advisory text includes headings/tables rendered as page content.
- UNKNOWN: machine-readable JSON/XML/CSV, RSS/Atom, bulk export, or downloadable archive for advisories.
- Public pages accessible without account/authentication in checked examples; no API credentials, cookies, or access limitations were documented in reviewed sources.

**Descarga completa:** UNKNOWN: no documented complete/bulk download URL or export mechanism found. Individual public HTML pages can be opened; this does not establish permission or a supported method for bulk collection. Do not infer scraping/API behavior.

**Sincronización incremental:** UNKNOWN: no official feed, cursor, change token, delta endpoint, or pagination contract found. Policy says advisories may be updated as information becomes available, so re-fetch/delta behavior is not specified.

**Cadencia:** Documented by NETGEAR Product Security page (marked LAST UPDATED: DECEMBER 2025): urgent issues published as soon as reasonably possible; other issues in a monthly security patch update. No guaranteed publication date/time or feed refresh SLA stated.

**Historial y revisiones:** Individual advisory disclaimer reserves NETGEAR's right to change/update and says it expects to update as new information becomes available. No public revision log, version IDs, prior revisions archive, or change API verified. Example advisory can include fixes after initial publication; revision timestamps/history UNKNOWN.

**Límites, autenticación y paginación:** No documented rate limits, pagination parameters, request quotas, authentication requirement for public advisory pages, API terms, or bulk-access controls found; these are UNKNOWN, not evidence of unlimited access. Page navigation/archive completeness is not established. Avoid automated collection absent explicit authorization and technical documentation.

**Identificadores, productos y versiones:** Advisories identify CVE IDs (sometimes multiple), vulnerability title/description, severity, affected product model identifiers, recommendation, and fixed firmware versions when available; may name end-of-support status, acknowledgments, and CVSS/CWE/CPE information. NETGEAR states it is a CNA and publishes CVE records within scope. Fields vary: PHP2Shell example notes affected models with impact under review and no fixed version yet; monthly bulletin example has CVE-2026-11732 and model-to-fixed-version details. Hardware revision/firmware ranges are not uniformly present. CVE links/records are related metadata, not proof of a NETGEAR bulk endpoint.

**Licencia y redistribución:** REVIEW_REQUIRED. No separate license or reuse grant for advisory text/content was located. NETGEAR individual advisory carries an 'as is' disclaimer and reservation to change/update; this is not a content license. General website terms address NETGEAR products/services and do not establish a specific permissive license for security-advisory text. Do not assume software-client licensing applies to content, or vice versa. Conservatively treat content as copyrighted/all rights reserved unless NETGEAR grants written permission or applicable law authorizes the use. REVIEW_REQUIRED before republication, redistribution, commercial use, or public mirroring. No verified blanket permission, attribution-only grant, or open-content license. If limited factual metadata use is approved, retain source URL, publisher attribution (NETGEAR Product Security Team), CVE identifiers, and retrieval/publication date; do not reproduce full advisory prose absent permission. Terms/legal interpretation should be reviewed by counsel. No PoCs or executable material collected.

**Valor y limitaciones:** High-value primary source for NETGEAR product security notices, affected models, severity, mitigation/fixed firmware guidance, and disclosure metadata. A broad advisory program rather than a documented structured dataset/feed: individual KB bulletins and urgent advisories may differ in structure and timing; coverage, historical completeness, machine interface, pagination, revision history and content reuse rights remain unverified. CVE database records are complementary, separately governed sources.

**Evidencia primaria revisada:**
- <https://www.netgear.com/security/advisories/>
- <https://www.netgear.com/security/product-security/>
- <https://www.netgear.com/security/bug-bounty-policy/>
- <https://www.netgear.com/about/terms-and-conditions/>
- <https://kb.netgear.com/000070958/October-2026-NETGEAR-Security-Advisory>
- <https://kb.netgear.com/000070960/NETGEAR-Security-Advisory-for-PHP2Shell-Vulnerabilities>
- <https://www.cve.org/CVERecord?id=CVE-2026-11731>
- <https://www.cve.org/Media/News/item/news/2025/08/12/NETGEAR-Added-as-CNA>

### 65. HPE Aruba Networking Security Advisories / HPE Security Bulletin Library

**Editor/publicador:** Hewlett Packard Enterprise Development LP (HPE Product Security Response Team; Aruba Networking advisories). **Dominio:** redes y telecomunicaciones; seguridad de productos. **Prioridad propuesta por la ficha:** high. **Confianza:** medium-high en endpoints/contenido de ejemplo y política; baja en automatización, bulk, límites y licencia general

**URL canónica:** <https://www.arubanetworks.com/support-services/security-bulletins/>. **Documentación:** <https://arubanetworking.hpe.com/techdocs/AOS-CX/10.15/HTML/hardening/Content/Chp_hard-mgmt/advis.htm>.

**Endpoints verificados:**
- <https://www.arubanetworks.com/support-services/security-bulletins/> — HPE Security Bulletin Library, consulta/listado público HTML (2,784 resultados en la fecha de consulta; cifra dinámica).
- <https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbnw05133en_us&docLocale=en_US> — plantilla de presentación del aviso individual; extracción de texto accesible no devolvió cuerpo del aviso, acceso completo UNKNOWN.
- <https://csaf.arubanetworking.hpe.com/2026/hpe_aruba_networking_-_hpesbnw05049.txt> — archivo TXT individual, contiene aviso firmado PGP; se verificó su contenido completo.
- <https://www.arubanetworks.com/techdocs/sdwan/docs/advisories/> — archivo de advisories legacy Silver Peak; la página dice que los nuevos avisos desde 2022-05-01 están en la biblioteca HPE.
- <https://www.arubanetworks.com/support-services/sirt> — política HPE PSRT y ubicación oficial del repositorio/archivo.

**Formatos y acceso:**
- Listado web HTML consultable públicamente; campos expuestos en la página incluyen título, extracto, CVE-ID, CVSS, fecha de publicación, severidad y controles de categoría/idioma/severidad/fecha.
- Aviso de ejemplo disponible como TXT plano con mensaje y firma PGP embebida; contiene secciones estructuradas en texto (ID, CVE, fecha, estado, severidad, revisión, productos, versiones, resolución e historial).
- DocDisplay HPE identificado por docId es endpoint de aviso web; cuerpo completo para el ejemplo HPESBNW05133 no fue legible mediante el extractor: formato/descarga directa de ese ejemplar UNKNOWN.
- No se verificó una exportación completa CSV/JSON/API ni feed agregable oficial en la documentación consultada.

**Descarga completa:** UNKNOWN para descarga masiva completa del catálogo o archivo. Se verificó lectura completa de un TXT individual firmado en csaf.arubanetworking.hpe.com; la biblioteca ofrece resultados web paginados visualmente (25 por página), pero no se verificó mecanismo oficial para descargar todos los avisos ni descarga de adjuntos/bulk.

**Sincronización incremental:** UNKNOWN. No se documentó endpoint/feed de deltas, cursor, marcas de agua ni API. El listado incluye release date y permite búsquedas/filtrado visual; no asumir scraping ni sondeo automatizado como interfaz soportada.

**Cadencia:** Sin intervalo periódico documentado. HPE publica avisos cuando hay vulnerabilidades/resoluciones para clientes; política PSRT dice que los avisos se publican en HPE Support Center y que existe servicio público gratuito de email de notificación, best-effort. La guía AOS-CX remite al archivo y a Security Alerts mailing list. La página legacy Silver Peak fija migración de nuevos avisos desde 2022-05-01.

**Historial y revisiones:** Los avisos individuales pueden incluir Revision History; el ejemplar HPESBNW05049 tiene Revision 1 / 2026-MAY-12 / Initial release. La biblioteca indica que alberga últimos avisos y archivo de anteriores según la política PSRT. No se verificó si conserva todas las revisiones ni una API de historial; conservar ID/revision/fechas y validar avisos revisados.

**Límites, autenticación y paginación:** La biblioteca fue accesible sin login en navegador/extractor. Presenta resultados 1–25 y controles visuales por idioma, categoría, severidad y fecha; total observado 2,784, susceptible a cambios. No se verificaron límites de tasa, paginación por URL estable, requisitos de autenticación para todas las fichas o endpoint programático: UNKNOWN. Descarga de software de corrección puede requerir Support Portal/cuenta o derechos de cliente; el aviso enlaza el portal, pero eso es distinto del acceso al contenido del aviso.

**Identificadores, productos y versiones:** Identificadores comprobados: Advisory ID HPESBNW05049, CVE-2026-23819..23823, referencias internas VULN-18/VULN-166/VULN-165/VULN-109/VULN-122, estado, severidad, fechas, revisión, CVSS, productos afectados/no afectados y versiones afectadas/corregidas/EoM. Los datos varían por aviso y suelen ser texto estructurado, no un esquema uniforme verificado.

**Licencia y redistribución:** Conservador: contenido protegido; licencia general del catálogo UNKNOWN/REVIEW_REQUIRED. Un aviso Aruba/HPE individual consultado declara expresamente que puede redistribuirse libremente después de la fecha de publicación, siempre que la copia sea completa e inalterada e incluya todos los datos y versionado. No extender esta autorización a la biblioteca, imágenes, software, firmware, parches, marcas ni otros documentos. Requiere revisión legal antes de republicación comercial o redistribución masiva. Permitir como máximo redistribución del aviso individual cuya cláusula esté presente, tras publicación, en copia completa y sin modificaciones; preservar texto, atribución/copyright, versión/revisión, fechas y firma PGP. No se verificó autorización general para extracción de catálogo, republicación/hosting de la colección o uso comercial; REVIEW_REQUIRED para esos usos. No descargar ni redistribuir software/PoCs bajo este registro.

**Valor y limitaciones:** Fuente primaria del fabricante de alto valor para divulgar vulnerabilidades, CVE, severidad/CVSS, alcance por producto/versión, mitigaciones y correcciones. Registro limitado a una ficha lógica para la biblioteca de avisos HPE Aruba; comprende componentes heterogéneos (biblioteca HPE compartida con productos HPE y avisos Aruba, avisos Aruba individuales, archivo Silver Peak anterior a 2022-05-01). No asumir que todo resultado del catálogo corresponde a Aruba. Sólo metadatos de explotación; no recolectar ni ejecutar PoCs/código. Sin interfaz automatizada, formato de exportación masiva, cadencia fija ni condiciones generales de reutilización comprobadas.

**Evidencia primaria revisada:**
- <https://www.arubanetworks.com/support-services/security-bulletins/>
- <https://www.arubanetworks.com/support-services/sirt>
- <https://arubanetworking.hpe.com/techdocs/AOS-CX/10.15/HTML/hardening/Content/Chp_hard-mgmt/advis.htm>
- <https://www.arubanetworks.com/techdocs/sdwan/docs/advisories/>
- <https://csaf.arubanetworking.hpe.com/2026/hpe_aruba_networking_-_hpesbnw05049.txt>
- <https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbnw05133en_us&docLocale=en_US>

### 66. F5 Security Notifications / Security Advisories (MyF5 knowledge base)

**Editor/publicador:** F5, Inc.. **Dominio:** redes e infraestructura; divulgación de vulnerabilidades de productos F5. **Prioridad propuesta por la ficha:** medium. **Confianza:** medium para contenido, baja para interfaz de ingesta y términos específicos de cada artículo

**URL canónica:** <https://my.f5.com/manage/s/article/K12201527>. **Documentación:** <https://my.f5.com/manage/s/article/K12201527>.

**Endpoints verificados:**

**Formatos y acceso:**
- HTML páginas de artículos MyF5; enlaces a artículos detallados documentados en overview.
- RSS histórico/custom feed descrito en K9957; endpoints/API actuales no verificados.

**Descarga completa:** UNKNOWN: no se verificó exportación/descarga completa estructurada de avisos ni archivo completo descargable; overview HTML mantiene listado histórico visible por periodos.

**Sincronización incremental:** UNKNOWN; APIs legacy RSS v1 y v2 retiradas el 2023-10-16 según snippet de búsqueda de K9957; RSS actual/custom feed requiere investigación manual; no inferir endpoint/scraping.

**Cadencia:** F5 publica notificaciones trimestrales y out-of-band/individuales; el calendario futuro no siempre está definido. La fuente enumera fechas pasadas y aconseja suscribirse a F5 Security Announcements. No implica garantía fija universal.

**Historial y revisiones:** K12201527 lista avisos, fechas y K-IDs para 2022–2026; cada artículo puede actualizarse, pero historial/versionado de revisiones no documentado/verificado.

**Límites, autenticación y paginación:** No hay API/endpoints confirmados. Acceso a páginas públicas probado por extracción; login, paginación, límites de solicitudes y filtros precisos: UNKNOWN. K9957 indica descontinuación de legacy RSS APIs v1/v2 desde 2023-10-16 (confirmado por snippet indexado; página dinámica no expuso texto al abrir). No implementar scraping ni API no documentada.

**Identificadores, productos y versiones:** IDs de artículos K-prefixed; CVE cuando aplica. Los advisories describen productos F5, componentes afectados y versiones/arreglos en artículos individuales; esquema/normalización global desconocidos. Referencia además QSN/out-of-band; no es un feed de CVE genérico.

**Licencia y redistribución:** Conservadora: REVIEW_REQUIRED para almacenar o reutilizar cuerpo de avisos. Términos web oficiales dan licencia limitada para uso informativo y prohíben reproducción, modificación, distribución, transmisión o republicación salvo permiso escrito; contenido pertenece a F5/proveedores. No asumir licencia abierta ni que publicar datos derivados o comerciales está permitido. No redistribuir ni republicar cuerpos/texto sin autorización escrita o revisión legal. Atribuir F5 y enlazar al artículo canónico; atribución no sustituye permiso. El software cliente/API y su licencia son distintos; no se verificó cliente/API oficial vigente ni licencia de contenido que habilite redistribución/comercial/publicación.

**Valor y limitaciones:** Fuente primaria útil para divulgaciones F5, impacto, recomendaciones y correcciones; amplia gama de BIG-IP, NGINX y otros productos. Esta ficha cubre solo artículos de avisos/overview, no documentación de APIs de productos BIG-IP ni todo MyF5. Sin API actual confirmada, formato máquina, descarga completa, sincronización delta ni límites; revisar K9957 directamente antes de cualquier integración.

**Evidencia primaria revisada:**
- <https://my.f5.com/manage/s/article/K12201527>
- <https://my.f5.com/manage/s/article/K9957>
- <https://community.f5.com/t/rss-feeds-are-now-available-for-the-f5-support-knowledge-base-on-myf5/71436>
- <https://www.f5.com/company/policies/terms-of-use>
- <https://my.f5.com/manage/s/article/K4602>

### 67. Cloudflare security advisories and infrastructure components (narrow source set)

**Editor/publicador:** Cloudflare, Inc.. **Dominio:** cloudflare.com. **Prioridad propuesta por la ficha:** medium. **Confianza:** medium: status endpoints and caps, ToS, Radar data license, and IPv4 list directly verified from official sources; changelog RSS endpoint URLs, IPv6 response, content-specific redistribution rights, update guarantees, and full advisory coverage remain REVIEW_REQUIRED/UNKNOWN.

**URL canónica:** <https://www.cloudflarestatus.com/>. **Documentación:** <https://www.cloudflarestatus.com/api>.

**Endpoints verificados:**
- <GET https://www.cloudflarestatus.com/api/v2/summary.json> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v2/status.json> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v2/components.json> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v2/incidents/unresolved.json> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v2/incidents.json> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v2/scheduled-maintenances/upcoming.json> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v2/scheduled-maintenances/active.json> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v2/scheduled-maintenances.json> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v3/incidents.rss> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v3/incidents.atom> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v3/maintenance.rss> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflarestatus.com/api/v3/maintenance.atom> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflare.com/ips-v4 %28plain-text IPv4 CIDRs%29> — endpoint revisado; ver limitaciones en la ficha
- <GET https://www.cloudflare.com/ips-v6 %28plain-text IPv6 CIDRs; documentation links the shared ranges page%29> — endpoint revisado; ver limitaciones en la ficha
- <Cloudflare changelog RSS: exact feed URLs are linked by the official RSS directory; URL values not exposed in extracted documentation and require manual link verification.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Status API v2: JSON; public, no authentication stated; official docs request identifiable User-Agent and discourage HTML scraping.
- Status API v3: RSS 2.0 and Atom 1.0; public.
- IPv4/IP ranges: plain text CIDR list at /ips-v4; IPv6 endpoint URL convention not fully inspected directly; REVIEW_REQUIRED.
- Product changelog: RSS feeds by product/product group, official directory; exact URLs not verified in extracted output.
- Security advisories as standalone comprehensive feed/API: UNKNOWN; documented evidence supports individual security-related product changelog posts, not a unified advisory database.

**Descarga completa:** Status APIs are snapshots/lists, not bulk archive downloads. /api/v2/incidents.json and /scheduled-maintenances.json each return 50 most recent records only. IP ranges can be fetched as full small text lists. No verified full export for all Cloudflare advisories or entire infrastructure data; UNKNOWN.

**Sincronización incremental:** Status API has unresolved and latest-50 endpoints; use documented polling and compare incident/maintenance IDs/timestamps. No delta cursor, webhook, or pagination documented. Changelog RSS supports feed consumption but retention/backfill behavior UNKNOWN. IP list has no delta mechanism; compare snapshots.

**Cadencia:** Status and maintenance update cadence is event-driven; no fixed interval documented. Cloudflare states IP ranges do not change frequently and changes are added before production. Changelog updates follow product releases; fixed cadence UNKNOWN.

**Historial y revisiones:** Status endpoints return latest 50 resolved/recent incidents and latest 50 maintenance records, not full history. Incident pages may preserve event updates; API history depth beyond 50 UNKNOWN. Changelog pages are dated posts but archival completeness/retention guarantee UNKNOWN. IP list has no revision history verified.

**Límites, autenticación y paginación:** Status API docs explicitly say most endpoints require no authentication; endpoints provided have no pagination parameters documented and list endpoints cap at 50 most recent. Send User-Agent with contact URL/email; missing User-Agent gets more aggressive rate limiting. No numeric rate limit documented. Do not scrape HTML. Cloudflare global API limits do not automatically apply to this separate status API. IP text endpoints are public; limits/auth UNKNOWN.

**Identificadores, productos y versiones:** Status incidents and maintenance have provider-native IDs, names, status/state, timestamps, components, and incident updates; exact schema fields beyond documented descriptions UNKNOWN. Component status values include operational/degraded_performance/partial_outage/major_outage. IPv4 list identifies CIDR network ranges; no product version. Changelog posts can identify product and publication date/version where provided. This is not a CVE advisory feed; advisory identifiers and affected product/version data are per post and not normalized/comprehensive (UNKNOWN).

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED before reproducing or redistributing source content. Cloudflare Radar API data is explicitly CC BY-NC 4.0 and therefore non-commercial only; it is a separate dataset and is excluded from this record. Cloudflare Website and Online Services Terms say Materials are protected/proprietary and no use absent express authorization; terms are not a blanket content license for status/changelog/IP data. Software/client licenses are separate and do not grant rights to source content. Treat source text and records as all-rights-reserved unless applicable license/permission is verified. Public accessibility is not permission to republish. Commercial redistribution, bulk republication, and public mirroring of status prose/changelog/advisory content: REVIEW_REQUIRED; use minimal factual metadata, source links, timestamps and attribution pending permission/legal review. Radar dataset has CC BY-NC 4.0 (noncommercial; attribution required); do not assume it covers these sources or permits commercial/public redistribution. Preserve Cloudflare attribution and original URLs where quotation is authorized.

**Valor y limitaciones:** Useful direct primary sources for service incidents/components/maintenance and shared anycast IP ranges; includes product changelog posts that may report security mitigations. Broad label is split into status API, IP range list, and changelog RSS. No verified standalone unified security-advisory endpoint; no inference of API/scraping. Excludes Radar datasets, customer-specific infrastructure, BGP feed/history, and vulnerability exploit/PoC material.

**Evidencia primaria revisada:**
- <https://www.cloudflarestatus.com/api>
- <https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/>
- <https://www.cloudflare.com/ips-v4>
- <https://developers.cloudflare.com/fundamentals/new-features/available-rss-feeds/>
- <https://developers.cloudflare.com/changelog/>
- <https://developers.cloudflare.com/radar/>
- <https://www.cloudflare.com/website-terms/>
- <https://developers.cloudflare.com/api/resources/radar/>

### 68. 3GPP Technical Specifications and Technical Reports repository

**Editor/publicador:** 3rd Generation Partnership Project (3GPP); soporte y alojamiento del Mobile Competence Centre (MCC), ETSI, por cuenta de los Organizational Partners. **Dominio:** telecomunicaciones / 4G-5G core y RAN; estándares relacionados con USIM/UICC. **Prioridad propuesta por la ficha:** high. **Confianza:** alta para fuente, periodicidad, esquema de versiones y copyright; media para persistencia/estructura de índices; UNKNOWN para API, cuotas, paginación, licencia del cliente y formatos exhaustivos.

**URL canónica:** <https://www.3gpp.org/ftp/specs/>. **Documentación:** <https://www.3gpp.org/specifications-technologies>.

**Endpoints verificados:**
- <https://www.3gpp.org/ftp/specs/ %28índice por rondas/fechas; latest, latest-drafts y archivos visibles%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.3gpp.org/ftp/Specs/archive/ %28archivo por series; p. ej. 23_series, 31_series, 36_series, 38_series%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.3gpp.org/dynareport/23-series.htm %28índice de serie y números/títulos%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.3gpp.org/specifications-technologies/releases %28releases y convención de versiones%29> — endpoint revisado; ver limitaciones en la ficha
- <https://portal.3gpp.org/ %28portal: listados por release; no se verificó API pública%29> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Documentos de especificación publicados como ficheros descargables; extensiones/formato de todos los elementos: REVIEW_REQUIRED.
- Acceso público gratuito a especificaciones; directorios web verificables, sin credenciales observadas en los índices inspeccionados.
- No se asume FTP/API, scraping automatizado ni endpoints de descarga no comprobados; el URL histórico ftp://ftp.3gpp.org aparece en documentación antigua, HTTPS actual confirmado para los índices web.

**Descarga completa:** Es posible obtener ficheros de especificación individuales del directorio público. Descarga completa masiva y empaquetado/manifest oficial para todo el corpus: UNKNOWN; no se verificó mecanismo soportado de snapshot integral.

**Sincronización incremental:** No hay API/delta/cursor/paginación programática documentados en la evidencia consultada. El árbol de rondas fecha carpetas y muestra conjuntos de especificaciones; sincronización incremental automática: REVIEW_REQUIRED.

**Cadencia:** 3GPP indica que las especificaciones aprobadas se publican gratuitamente cuatro veces al año, después de cada reunión plenaria trimestral TSG; MCC las publica tan pronto como sea posible tras la ronda. El ritmo de correcciones fuera de ronda no se garantiza.

**Historial y revisiones:** Carpeta archive por series guarda versiones anteriores cuando disponibles; página de descargas ETSI indica que versiones antiguas están en archive y las versiones por especificación se agrupan bajo su nombre. La versión TS/TR sigue esquema release.x.y: x cambia por CR aprobada; y por cambio editorial (con excepciones descritas); cambio consignado en anexo Change history. Cobertura histórica no garantizada.

**Límites, autenticación y paginación:** Sin límite cuantitativo, rate limit, SLA, paginación, política de robots ni endpoint estable para ingestión verificado: UNKNOWN/REVIEW_REQUIRED. El portal puede requerir interacción; no se infiere API. Documentos técnicos públicos; otros documentos/áreas de delegados tienen acceso diferente.

**Identificadores, productos y versiones:** Identificadores principales: número TS/TR (series y número, p. ej. TS 23.xxx, 31.xxx, 36.xxx, 38.xxx), release y versión A.B.C. Series 23 cubre arquitectura/protocolos de core; 36 LTE/E-UTRA RAN; 38 NR/5G RAN; 31 incluye aspectos UICC/USIM; scope exacto SIM/eSIM requiere seleccionar especificaciones, y eSIM comercial/perfiles no queda cubierto exhaustivamente. Productos/firmware de fabricantes de equipos: no son este repositorio.

**Licencia y redistribución:** CONSERVADOR: derechos de autor de TS/TR aprobados pertenecen conjuntamente a los Organizational Partners. No es licencia abierta (no asumir CC/permiso de republicación); material disponible gratuitamente para consulta/descarga, pero reproducción, distribución o publicación requiere permiso expreso conforme a términos/procedimiento de copyright. Separar contenido de especificaciones del software cliente: no se identificó licencia del software del sitio/cliente; UNKNOWN. Uso de código normativo para diseño de producto está tratado en FAQ con condiciones y caveat de IPR; no implica autorización de redistribuir copias del texto/código. No reproducir, redistribuir ni publicar contenido 3GPP, total o parcialmente, sin autorización previa expresa; verificar y solicitar autorización de copyright vía ETSI Legal/3GPP. Uso comercial/publicación: REVIEW_REQUIRED y presumir prohibido sin autorización escrita. Atribución por sí sola no sustituye permiso. Existen derechos de terceros/IPR esenciales separados; revisar licencias de patentes. Evitar almacenar/publicar copias en el catálogo; preferir enlaces y metadatos factuales.

**Valor y limitaciones:** Fuente primaria de estándares interoperables para 4G/5G core y RAN y algunas especificaciones USIM/UICC. No es inventario de equipos, SIM comerciales, perfiles eSIM ni datos de productos/versiones de vendor. Registro deliberadamente limitado al repositorio 3GPP; no fusiona GSMA, ETSI deliverables, fabricantes ni bases de vulnerabilidades. No ejecutar ni descargar código/PoCs; referencias de explotación solo como metadatos si se catalogan aparte.

**Evidencia primaria revisada:**
- <https://www.3gpp.org/specifications-technologies>
- <https://www.3gpp.org/ftp/specs/>
- <https://www.3gpp.org/ftp/Specs/archive/>
- <https://portal.etsi.org/new3g/specs/download.htm>
- <https://www.3gpp.org/specifications-technologies/releases>
- <https://www.3gpp.org/dynareport/23-series.htm>
- <https://www.3gpp.org/dynareport/36-series.htm>
- <https://www.3gpp.org/dynareport/38-series.htm>
- <https://www.3gpp.org/dynareport/31-series.htm>
- <https://www.3gpp.org/about-us/3gpp-faqs>
- <https://www.3gpp.org/about-us/legal-matters>
- <https://www.3gpp.org/terms-of-use>

### 69. Axis Communications PSIRT Security Advisories

**Editor/publicador:** Axis Communications AB / Axis Product Security Team (PSIRT); Axis states it is a CVE Numbering Authority (CNA) since April 2021. **Dominio:** axis.com. **Prioridad propuesta por la ficha:** high. **Confianza:** high for official pages, published scope and listed record fields; low/UNKNOWN for machine access, cadence, full export and reuse permissions

**URL canónica:** <https://help.axis.com/en-us/security-advisories>. **Documentación:** <https://help.axis.com/en-us/axis-vulnerability-management-policy>.

**Endpoints verificados:**
- <https://help.axis.com/en-us/security-advisories %28official web registry; directly verified%29> — endpoint revisado; ver limitaciones en la ficha
- <https://help.axis.com/download/release_notes_security_advisories_t10217090_2506.pdf %28official PDF download; static document, not established as complete/current machine feed%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.axis.com/support/cybersecurity/security-notification-service %28official email subscription, not a data API%29> — endpoint revisado; ver limitaciones en la ficha
- <No API, JSON/CSV export, RSS/Atom endpoint, or pagination endpoint verified; do not infer or scrape other routes.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- HTML web registry, publicly readable without observed login.
- PDF release-notes/advisory document, direct public URL.
- Email notification subscription form for future notices; subscription access details beyond form are UNKNOWN.
- Structured machine-readable formats: UNKNOWN.

**Descarga completa:** Registry is a browsable HTML page and provides no verified bulk dataset/export. One directly linked official PDF exists, but completeness and synchronization with the registry are UNKNOWN; do not treat it as a full feed.

**Sincronización incremental:** UNKNOWN; no documented API, cursor, delta, webhook, or feed verified. Official email notification service is documented for future information but its payload/schema/delivery mechanics are UNKNOWN.

**Cadencia:** No fixed publication/update cadence documented on the registry or policy pages. Security notification emails are sent for Axis-specific vulnerabilities regardless of CVSS v4 score (policy).

**Historial y revisiones:** Registry contains historical CVE records grouped by product and year and says earlier Axis Critical Vulnerability (ACV) IDs changed to CVE IDs after CNA approval in April 2021. Versioned page revisions/changelog and guaranteed retention policy UNKNOWN.

**Límites, autenticación y paginación:** Public registry page read without authentication; no API auth scheme, rate limits, page-size limits, or pagination documented/verified. Do not invent API access or scraping behavior.

**Identificadores, productos y versiones:** CVE identifiers used; pre-April-2021 Axis issues used ACV IDs. Registry provides product/service grouping, CVSS severity, patched/released versions, and advisory summaries where available (e.g., AXIS OS, AXIS Camera Station, analytics). Exact affected-product/version details vary by record; some entries show TBA or limited disclosure. Registry says it covers Axis-specific vulnerabilities and lists selected open-source vulnerabilities; policy says advisories are typically only for Axis-specific issues.

**Licencia y redistribución:** REVIEW_REQUIRED. No explicit content license, copyright permission, or reuse license for the advisory registry/PDF was verified. Treat content as copyrighted proprietary publisher material; allow only link/reference and minimal factual metadata pending legal review. This is separate from any software/client license and does not assert one. REVIEW_REQUIRED for republication, bulk copying, mirroring, commercial use, or redistribution of advisory text/PDF. Attribution should identify Axis Communications and link the canonical advisory/registry; attribution does not itself grant reuse rights. CVE identifiers and factual metadata may be recorded cautiously, but bulk rights are UNKNOWN.

**Valor y limitaciones:** High-value primary vulnerability notices for Axis cameras, AXIS OS and related products/services, with CVE, severity, affected/fixed-version details and advisory links when disclosed. The source is a broad registry across Axis products/software/services, not a camera-only feed; disclosure may be intentionally minimal and fields vary. It excludes 2N under the policy. No verified structured export, full-download guarantee, revision feed, or content-reuse license.

**Evidencia primaria revisada:**
- <https://help.axis.com/en-us/security-advisories>
- <https://help.axis.com/en-us/axis-vulnerability-management-policy>
- <https://www.axis.com/support/cybersecurity/vulnerability-management>
- <https://www.axis.com/support/cybersecurity/security-notification-service>
- <https://www.axis.com/report-vulnerability>
- <https://help.axis.com/download/release_notes_security_advisories_t10217090_2506.pdf>

### 70. Hikvision Security Advisories (HSRC; IoT y cámaras)

**Editor/publicador:** Hikvision Security Response Center (HSRC), Hikvision. **Dominio:** ciberseguridad / avisos de vulnerabilidad de productos IoT, videovigilancia y otros productos Hikvision. **Prioridad propuesta por la ficha:** high. **Confianza:** medium: verificados dos avisos oficiales individuales; página índice y política ubicadas pero contenido no extraíble, por lo que detalles de acceso/cadencia/condiciones siguen UNKNOWN o REVIEW_REQUIRED

**URL canónica:** <https://www.hikvision.com/us-en/support/cybersecurity/security-advisory/>. **Documentación:** <https://www.hikvision.com/us-en/policies/vulnerability-disclosure-policy/>.

**Endpoints verificados:**
- <https://www.hikvision.com/us-en/support/cybersecurity/security-advisory/ %28índice canónico localizado; su contenido no pudo extraerse durante esta revisión%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.hikvision.com/us-en/support/cybersecurity/security-advisory/security-vulnerability-in-some-hikvision-products/ %28aviso primario verificado, HSRC-202311-03%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.hikvision.com/en/support/cybersecurity/security-advisory/security-vulnerabilities-in-some-hikvision-cameras/ %28aviso primario verificado, HSRC-202607-01; cinco CVE%29> — endpoint revisado; ver limitaciones en la ficha
- <No se verificó endpoint API, feed, sitemap dedicado, exportación ni descarga masiva.> — endpoint revisado; ver limitaciones en la ficha
- <https://www.hikvision.com/us-en/policies/vulnerability-disclosure-policy/ %28URL oficial encontrada; contenido no extraíble en esta comprobación%29> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Páginas HTML de avisos, accesibles públicamente por HTTPS en ejemplos abiertos; extracción de algunas páginas bloqueada o solo muestra aviso de cookies.
- Los avisos incluyen texto estructurado: número HSRC, fecha inicial, resumen, CVE, CVSS, versiones/productos afectados, corrección/contacto y, según aviso, historial de versiones.
- Formato de exportación estructurado (JSON/XML/CSV/RSS): UNKNOWN. No asumir API ni scraping.

**Descarga completa:** No se verificó descarga completa del corpus, paquete, archivo ni mecanismo de exportación. Los avisos remiten a descargas de firmware en el sitio oficial, pero esas descargas son software y quedan fuera de esta ficha. UNKNOWN para cobertura/descarga integral de avisos.

**Sincronización incremental:** UNKNOWN: no se documentó ni verificó API, feed, delta, cursor, paginación, ETag, orden estable o mecanismo incremental. No inferir scraping; cualquier integración requiere validación y autorización separada.

**Cadencia:** UNKNOWN como intervalo/SLA. Hay publicaciones fechadas y revisiones de avisos; frecuencia no documentada en páginas verificadas.

**Historial y revisiones:** HSRC-202311-03 muestra revisión explícita V1.0 (2023-11-23), V1.1 (2023-11-29; versiones afectadas actualizadas) y V1.2 (2023-12-04; versiones afectadas actualizadas). HSRC-202607-01 declara que Hikvision puede revisar o actualizar el documento en cualquier momento, pero el texto abierto no presenta registro de revisiones. Disponibilidad de historial completo: UNKNOWN.

**Límites, autenticación y paginación:** Los ejemplos de avisos son públicos, sin inicio de sesión aparente. Autenticación, límites/rate limits, paginación, filtros, retención y cobertura histórica del índice: UNKNOWN. No se verificó ni debe inferirse endpoint automatizado.

**Identificadores, productos y versiones:** Identificadores observados: SN No. HSRC-202311-03 y HSRC-202607-01; CVE-2023-48121 y CVE-2026-57599, CVE-2026-57600, CVE-2026-61390, CVE-2026-61391, CVE-2026-61392. Campos observados: fecha inicial, CVSS v3.1, nombres/modelos o familias y versiones/fechas de build afectadas; p. ej. aviso 2023 lista modelos y build dates. El aviso de cámaras de 2026 remite a página oficial para modelos/versiones específicos, no incluidos en el texto extraído. Esquema global/cobertura completa: UNKNOWN.

**Licencia y redistribución:** REVIEW_REQUIRED. No se verificó licencia explícita que autorice reutilización de textos de advisories, bases de datos o imágenes. Aviso 2026 declara “AS IS”, ausencia de garantías y derecho a revisar/actualizar; esto no concede licencia de copia. Mantener software/firmware/PoCs estrictamente fuera de alcance. Tratar contenido como derechos reservados hasta revisión legal de términos aplicables. No hay autorización verificada para redistribución, republicación comercial, publicación de texto íntegro, scraping o creación de corpus derivado. Uso prudente: almacenar metadatos mínimos (URL, ID HSRC/CVE, fechas, productos/versión y resumen propio), enlazar al original y atribuir Hikvision/HSRC; abstenerse de copiar cuerpos completos o redistribuir contenido hasta aprobación legal. Condiciones exactas de atribución/licencia: REVIEW_REQUIRED.

**Valor y limitaciones:** Fuente primaria del fabricante para avisos de seguridad de Hikvision; ofrece CVE/CVSS, alcance de productos/versiones, mitigación y en ocasiones revisiones. Agrupación amplia: los avisos incluyen cámaras, grabadores, Hik-Connect y otros productos; esta ficha cubre solo contenido de advisories, no firmware ni descargas. El índice y la política de divulgación no fueron legibles con extracción en esta verificación; no se verificaron cadencia, límites, API ni exportación. No ejecutar ni descargar PoCs/código; aquí solo se registra metadata descriptiva de vulnerabilidad.

**Evidencia primaria revisada:**
- <https://www.hikvision.com/us-en/support/cybersecurity/security-advisory/>
- <https://www.hikvision.com/us-en/support/cybersecurity/security-advisory/security-vulnerability-in-some-hikvision-products/>
- <https://www.hikvision.com/en/support/cybersecurity/security-advisory/security-vulnerabilities-in-some-hikvision-cameras/>
- <https://www.hikvision.com/us-en/policies/vulnerability-disclosure-policy/>
- <https://www.hikvision.com/us-en/legal/terms-of-use/>

### 71. Dahua PSIRT Security Advisories (SA)

**Editor/publicador:** Zhejiang Dahua Technology Co., Ltd. (Dahua PSIRT). **Dominio:** dahuasecurity.com. **Prioridad propuesta por la ficha:** high. **Confianza:** media-alta para campos y restricciones verificadas en páginas oficiales; baja para cobertura total, descarga completa, interfaz de listado, límites y cadencia (UNKNOWN). Revisión solicitada: 2026-11-14.

**URL canónica:** <https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt>. **Documentación:** <https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt>.

**Endpoints verificados:**
- <https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt> — página PSIRT oficial, con acceso a Security Advisories y Security Notices; listado muestra control ‘Go to Page’/paginación, pero mecanismo técnico/API no verificado.
- <https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt/security-advisory-%E2%80%93vulnerability-found-in-some-dahua-products> — advisory oficial DHCC-SA-202510-001.
- <https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt/dhcc-sa-202302-001:security-advisory-%E2%80%93-unauthorized-device-timestamp-modification-vulnerability-exists-in-some-dahua-embedded-products> — advisory histórico DHCC-SA-202302-001.
- <https://www.dahuasecurity.com/page/terms-of-use> — términos de uso del sitio oficial.
- <https://www.dahuasecurity.com/support/downloadCenter> — centro oficial de descarga de software citado por advisories; no forma parte de la descarga de contenido advisory.

**Formatos y acceso:**
- Páginas HTML públicas individuales; contenido extraíble como texto/HTML, sin formato de exportación/bulk documentado.
- La página PSIRT distingue Security Advisories (SA) y Security Notices (SN); esta ficha cubre solo SA.
- Al menos los dos advisories consultados fueron accesibles sin autenticación mediante página web. Otros registros/enlaces pueden requerir inicio de sesión: resultados oficiales indican ‘Please Sign In’ en algunos casos. Acceso uniforme UNKNOWN.

**Descarga completa:** UNKNOWN. No se verificó descarga completa del conjunto ni exportación oficial; solo se verificaron páginas individuales. Software/firmware enlazado o mencionado es un recurso separado, no debe descargarse como parte de la ingesta de advisories.

**Sincronización incremental:** UNKNOWN. No se verificó feed, API, sitemap específico, endpoint de cambios ni mecanismo delta. No inferir scraping/API; planificar sincronización solo tras autorización y verificación de interfaz publicada.

**Cadencia:** No se documenta cadencia fija de publicación de SA. La página PSIRT documenta tiempos de respuesta a reportes (acuse dentro de 2 días hábiles y conclusión dentro de 7 días hábiles; casos complejos se comunican según situación), no periodicidad del catálogo.

**Historial y revisiones:** Las páginas individuales pueden presentar historial de revisión. Ejemplo DHCC-SA-202510-001 muestra V1.0, publicación inicial, 15 Oct 2025; DHCC-SA-202302-001 muestra V1.0, publicación inicial, 2023-02-08. Retención/completitud del historial global UNKNOWN; los cambios futuros de revisiones deben comprobarse por advisory.

**Límites, autenticación y paginación:** El portal presenta navegación ‘Go to Page’ para avisos; parámetros, tamaño de página, límites, orden, límites de tasa, autenticación para listados completos y paginación automatizable UNKNOWN. Hay evidencia de páginas/advisories que solicitan ‘Please Sign In’, por lo que no asumir acceso anónimo completo. No inferir endpoint/API ni automatizar scraping.

**Identificadores, productos y versiones:** Ejemplos verificados: Advisory ID DHCC-SA-202510-001 con CVE-2025-31702; DHCC-SA-202302-001 con CVE-2022-30564. Campos pueden incluir descripción, CVE, puntuación CVSS, modelos/series afectados, versión o intervalo de build time, firmware correctivo y revisión. Cobertura varía por advisory; algunos listan modelos concretos o series y firmware. Para CVE/metadata de explotación, conservar solo identificadores y descripción resumida permitida; no descargar ni ejecutar PoC/código.

**Licencia y redistribución:** Conservador: contenido web propiedad de Dahua salvo indicación distinta. Los términos del sitio reservan derechos y limitan uso al personal/no comercial; reproducción, distribución, modificación, publicación, descarga/almacenamiento/transmisión fuera del uso personal requieren consentimiento previo escrito. No se identificó licencia abierta específica para el CONTENIDO de advisories. La licencia del software/firmware cliente es distinta y UNKNOWN; no inferir que permiso para obtener firmware otorga derechos sobre advisories, ni viceversa. REVIEW_REQUIRED antes de republicar contenido sustancial. Enlaces/URL y referencias breves con atribución son la vía conservadora; confirmar con asesoría/propietario si se pretende republicación, redistribución comercial, almacenamiento de texto completo o publicación de extractos extensos. No publicar copias completas ni crear derivados sin permiso escrito. Atribución recomendada: ‘Zhejiang Dahua Technology Co., Ltd. / Dahua PSIRT, [ID de advisory], [fecha], [URL]’. Los términos permiten enlazar a la página principal bajo condiciones; no equivalen a licencia de republicación de contenido.

**Valor y limitaciones:** Fuente primaria del fabricante para vulnerabilidades de productos Dahua (IoT, cámaras, NVR y otros productos/soluciones), CVE, CVSS, rangos de firmware/build, medidas correctivas y revisiones. El portal agrupa SA y SN; alcance acotado a SA. No es un feed estructurado ni necesariamente exhaustivo/descargable; acceso y datos disponibles varían por registro, listado completo e histórico no verificados.

**Evidencia primaria revisada:**
- <https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt>
- <https://www.dahuasecurity.com/es/about-dahua/trust-center/dahua-psirt>
- <https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt/security-advisory-%E2%80%93vulnerability-found-in-some-dahua-products>
- <https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt/dhcc-sa-202302-001:security-advisory-%E2%80%93-unauthorized-device-timestamp-modification-vulnerability-exists-in-some-dahua-embedded-products>
- <https://www.dahuasecurity.com/page/terms-of-use>
- <https://www.dahuasecurity.com/support/downloadCenter>

### 72. Hanwha Vision Security Vulnerability Response Center (S-CERT) — WISENET product reports

**Editor/publicador:** Hanwha Vision Co., Ltd. (S-CERT); la empresa indica que participa como CNA del programa CVE desde septiembre de 2023.. **Dominio:** IoT / cámaras de videovigilancia y productos WISENET. **Prioridad propuesta por la ficha:** media — alta relevancia como fabricante primario y fuente de remediación; menor automatización/descubribilidad comprobada. **Confianza:** media para política oficial, PDF endpoints de muestra y acceso; baja para exhaustividad, sincronización y licenciamiento

**URL canónica:** <https://www.hanwhavision.com/global/support/cybersecurity>. **Documentación:** <https://www.hanwhavision.com/global/support/cybersecurity>.

**Endpoints verificados:**
- <https://www.hanwhavision.com/global/support/cybersecurity> — página oficial de proceso/política S-CERT; indica que informes y firmware corregido se publican en el sitio; visualización extraída indica ‘No data exists’ en Add RSS Feed.
- <https://www.hanwhavision.com/wp-content/uploads/2024/06/Camera-Vulnerability-Report-CVE-2023-5037-5038.pdf> — URL directa de informe PDF oficial, accesible sin autenticación en la verificación.
- <https://www.hanwhavision.com/wp-content/uploads/2025/12/Camera-Vulnerability-ReportCVE-2025-5259852601-8075.pdf> — URL directa de informe PDF oficial, accesible sin autenticación en la verificación.
- <https://www.cve.org/PartnerInformation/ListofPartners/partner/Hanwha_Vision> — perfil de partner CNA oficial CVE (la extracción solo devolvió la cabecera general; no se verificaron endpoints de registros).

**Formatos y acceso:**
- HTML de política/proceso; PDF de informes de vulnerabilidad observados.
- Acceso web público sin login observado a la página y a las dos URLs PDF indicadas.
- No se verificaron API, JSON/CSV, feed RSS operativo, índice completo de informes, descarga masiva ni esquemas de metadatos; no inferirlos.

**Descarga completa:** UNKNOWN. La existencia de PDFs individuales con acceso público fue verificada; no hay evidencia oficial comprobada de exportación/descarga completa del conjunto de avisos ni índice exhaustivo.

**Sincronización incremental:** UNKNOWN. La página alude a RSS, pero la extracción oficial muestra ‘No data exists’; no se verificó URL de feed, soporte de deltas, cursor, fecha de modificación ni paginación. No inferir scraping/API.

**Cadencia:** No hay cadencia de publicación documentada. La política describe respuesta inicial dentro de 2 días hábiles y respuesta sobre acción/distribución dentro de 10 días hábiles; detalles/firmware no se divulgan hasta 90 días desde recepción o fecha acordada; el informe se publica junto con firmware corregido. Esto no equivale a calendario de actualización.

**Historial y revisiones:** La política dice que los detalles se publican con el firmware corregido en el sitio. No se verificó registro completo, retención, changelog ni historial de revisiones de avisos; fecha/versionado de cada PDF es UNKNOWN salvo lo observable en URL. El programa CNA comenzó en septiembre de 2023 según la página oficial.

**Límites, autenticación y paginación:** Autenticación: no requerida para las URLs HTML/PDF verificadas. Límites/cuotas, paginación, filtros, disponibilidad garantizada y tamaño máximo: UNKNOWN. No se encontró endpoint de listado documentado; RSS aparece sin datos en contenido extraído. No deducir rutas de descarga a partir de enlaces de ficheros.

**Identificadores, productos y versiones:** La política promete detalles de vulnerabilidad, productos afectados y versiones de firmware en reportes una vez publicado el parche; algunos avisos identifican CVE (p. ej., CVE-2023-5037/5038 en URL oficial). No se extrajeron ni validaron los valores del cuerpo de los PDFs en esta revisión; cobertura de campos consistente, formatos de modelo/firmware y esquema: UNKNOWN. CVE es identificador posible, no garantía de que cada aviso lo tenga.

**Licencia y redistribución:** REVIEW_REQUIRED; aplicar licencia conservadora. No se verificó licencia específica del contenido de avisos/PDF, permiso de republicación ni licencia de datos. No asumir que software cliente/SDK, firmware o términos generales autorizan reutilizar el contenido editorial/documental. Tratar separado cualquier software/firmware y no redistribuirlos bajo esta ficha. Hasta confirmación escrita o licencia explícita: conservar solo metadatos factuales mínimos y URLs; no republicar ni empaquetar PDFs, texto completo, imágenes, firmware o exploit details. Atribución recomendada: ‘Hanwha Vision Co., Ltd., S-CERT; fuente: URL; consultado 2026-11-14’. La atribución no sustituye autorización. Uso comercial, republicación pública, scraping/descarga automatizada y redistribución: REVIEW_REQUIRED.

**Valor y limitaciones:** Fuente primaria del fabricante para vulnerabilidades de productos WISENET, medidas correctivas y versiones afectadas cuando se libera el parche. Cobertura de cámaras/IoT no debe extrapolarse a todos los productos Hanwha: política se centra en WISENET. Sin catálogo exhaustivo, endpoint/feed útil, formato estructurado, sync incremental ni términos de contenido verificados; ventana de divulgación diferida. Respetar indicación del usuario: referencias de explotación solo metadata; no ejecutar ni descargar PoCs/código.

**Evidencia primaria revisada:**
- <https://www.hanwhavision.com/global/support/cybersecurity>
- <https://www.hanwhavision.com/wp-content/uploads/2024/06/Camera-Vulnerability-Report-CVE-2023-5037-5038.pdf>
- <https://www.hanwhavision.com/wp-content/uploads/2025/12/Camera-Vulnerability-ReportCVE-2025-5259852601-8075.pdf>
- <https://www.cve.org/PartnerInformation/ListofPartners/partner/Hanwha_Vision>
- <https://compliance.hanwhavision.com/>
- <https://www.hanwhavision.com/us/policy/terms>

### 73. Bosch PSIRT security advisories (incl. IoT y consumo)

**Editor/publicador:** Robert Bosch GmbH / Bosch PSIRT (incluye marcas y divisiones Bosch). **Dominio:** Bosch product security advisories. **Prioridad propuesta por la ficha:** medium. **Confianza:** medium en contenido/campos de advisories y existencia de feed; bajo en licencia, APIs/feed exacto, límites y descarga masiva

**URL canónica:** <https://psirt.bosch.com/security-advisories/>. **Documentación:** <https://psirt.bosch.com/security-advisories/>.

**Endpoints verificados:**
- <https://psirt.bosch.com/security-advisories/ %28página pública HTML; listado por años y enlaces a fichas individuales%29> — endpoint revisado; ver limitaciones en la ficha
- <https://psirt.bosch.com/security-advisories/bosch-sa-196933-bt.html %28ficha de ejemplo, URL publicada directamente%29> — endpoint revisado; ver limitaciones en la ficha
- <Feeds Atom/RSS anunciados por el portal, pero URL exacta de cada feed: UNKNOWN; no construir por inferencia.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- HTML públicamente accesible en navegador, sin iniciar sesión observado.
- La ficha incluye texto estructurado en página web con ID del advisory, CVEs, CVSS, producto afectado, publicación/última actualización y solución.
- El portal anuncia suscripción Atom/RSS; formato/URL exacta y mecanismo de acceso del feed: REVIEW_REQUIRED.
- No se verificó descarga de dataset en JSON/CSV/XML ni API; no inferir endpoint ni scraping.

**Descarga completa:** UNKNOWN. Hay listado público HTML histórico y enlaces a advisories; no se verificó exportación/descarga completa en un único archivo ni garantía de exhaustividad mediante descarga automatizada.

**Sincronización incremental:** El sitio anuncia feeds Atom/RSS para notificación de nuevos advisories, pero los URLs, campos, retención, cursor/delta y garantías de entrega no fueron verificados. No afirmar sincronización incremental hasta validar el feed oficial.

**Cadencia:** Sin periodicidad programada documentada en las páginas consultadas. Publicaciones ad hoc; advisory de ejemplo indica fechas de publicación y última actualización.

**Historial y revisiones:** La página de índice presenta registros por año (el contenido observado incluye 2016–2025). Las fichas individuales pueden incluir historial explícito: BOSCH-SA-196933-BT registra publicación 2021-05-28 y actualización 2023-02-03, además de entradas de revisión. No se verificó política de retención ni garantía de que todas las revisiones anteriores se preserven en el índice.

**Límites, autenticación y paginación:** El HTML del índice es público y no solicitó autenticación en la inspección. Autenticación del feed: UNKNOWN. Límites de tasa, paginación, parámetros, cuotas, términos de uso del portal para harvesting y estabilidad de enlaces: UNKNOWN. El índice organiza por año; no se verificó paginación/API. Consultar condiciones antes de automatizar.

**Identificadores, productos y versiones:** IDs Bosch advisory (p. ej. BOSCH-SA-196933-BT), CVE, puntajes CVSS, títulos, productos Bosch y, cuando está disponible, rangos de firmware/software afectados/fijos; fichas pueden incluir revisiones. Ejemplo oficial identifica B426/B426-CN/B429-CN/B426-M y versiones afectadas. No todos los avisos garantizan CVE, versión o producto con granularidad uniforme.

**Licencia y redistribución:** REVIEW_REQUIRED para reutilización del contenido del portal PSIRT: no se verificó licencia abierta ni permiso de redistribución del texto. Tratar contenido de advisories como copyright/restricción desconocida, conservar solo metadatos mínimos necesarios y obtener revisión legal antes de republicar textos completos. Separadamente, el repositorio oficial BoschSmartHome/bosch-smart-home-files impone términos específicos a sus archivos OTAU (uso privado no comercial, no reempaquetar/revender) y licencia CC BY-NC-ND 4.0 para su documentación; esos términos no son una licencia del contenido de PSIRT y no deben extrapolarse. No se halló permiso explícito de redistribución comercial, republicación o sindicación del contenido PSIRT; REVIEW_REQUIRED. Para publicación, limitarse provisionalmente a referencias/enlaces y hechos bibliográficos/metadatos, con atribución Bosch PSIRT y URL de origen; esto no constituye autorización legal. No copiar advisory completo ni redistribuir archivos de firmware. La atribución no sustituye permiso/licencia.

**Valor y limitaciones:** Fuente primaria de Bosch para vulnerabilidades de productos de múltiples divisiones, incluidos IoT/Smart Home, cámaras, aplicaciones y dispositivos de consumo; contiene CVE/CVSS, productos/versiones, mitigaciones y fechas. No es un feed acotado exclusivamente a consumo: contiene también productos industriales, empresariales y de terceros. Para alcance consumer filtrar por producto con curación humana, preservando referencia al advisory; cobertura, endpoint/feed exacto, descarga masiva, límites y licencia del contenido requieren validación adicional. No se consultaron ni descargaron PoCs/código.

**Evidencia primaria revisada:**
- <https://psirt.bosch.com/security-advisories/>
- <https://psirt.bosch.com/security-advisories/bosch-sa-196933-bt.html>
- <https://psirt.bosch.com/>
- <https://github.com/BoschSmartHome/bosch-smart-home-files>
- <https://www.bosch-smarthome.com/gb/en/software-securityupdates/>

### 74. Synology Product Security Advisories (NAS y productos Synology)

**Editor/publicador:** Synology Inc. (Synology Security Team). **Dominio:** synology.com. **Prioridad propuesta por la ficha:** high. **Confianza:** Alta en endpoints RSS, campos observados, contenido de fichas y términos; media en exhaustividad/alcance; revisión legal necesaria para reutilización.

**URL canónica:** <https://www.synology.com/en-global/security/advisory>. **Documentación:** <https://global.download.synology.com/download/Document/Software/WhitePaper/Os/DSM/All/enu/Synology_Security_White_Paper_enu.pdf>.

**Endpoints verificados:**
- <https://www.synology.com/en-global/security/advisory> — endpoint revisado; ver limitaciones en la ficha
- <https://www.synology.com/api/rssfeed/security/en-global> — RSS 2.0 XML confirmado directamente, sin login observado.
- <https://www.synology.com/en-global/security/advisory/Synology_SA_26_19> — ficha actual examinada.
- <https://www.synology.com/en-global/security/advisory/Synology_SA_24_20> — ficha histórica examinada.
- <En el RSS los links usan /en-global/support/security/{ID}; endpoint final canónico no confirmado para esa ruta.> — endpoint revisado; ver limitaciones en la ficha
- <No verificados endpoints de API distintos del RSS, bulk export, paginación, ni scraping.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- RSS 2.0 XML público con title, link, description, pubDate, author, GUID, lastBuildDate.
- Fichas HTML individuales públicas; incluyen identificador, severidad/estado, resumen, productos/versiones afectados y corregidos, mitigación, CVE/CVSS/CWE, acknowledgements y sección Revision cuando disponible.
- JSON, CSV, archivo de descarga completa: UNKNOWN.
- Synology indica que publica vulnerabilidades una vez disponibles los arreglos y puede no publicar detalles exactos.

**Descarga completa:** UNKNOWN: no se verificó snapshot ni descarga de archivo completo. RSS contiene metadatos y resúmenes; no es el contenido íntegro de todas las fichas ni se garantiza cobertura histórica.

**Sincronización incremental:** RSS es el mecanismo incremental verificado: detectar novedades/diferencias por GUID, link y pubDate, consultar ficha individual. Retención y exhaustividad del feed UNKNOWN; no asumir backfill completo. lastBuildDate observado: Fri, 13 Nov 2026 10:41:26 +0800.

**Cadencia:** No hay intervalo/cadencia fija documentada. White paper: tras aplicar el arreglo, PSIRT publica aviso, actualiza RSS y envía e-news de seguridad. Observación del feed muestra actividad irregular.

**Historial y revisiones:** Las fichas pueden mostrar revisiones numeradas, fechadas y descritas. SA-24:20 presentaba 9 revisiones (2024-11-05 a 2025-03-27); SA-26:19 revisión 1, initial public release 2026-11-10. Historial global/API de revisiones UNKNOWN.

**Límites, autenticación y paginación:** RSS observado público sin autenticación. Cuotas, rate limits, tamaño máximo y SLA UNKNOWN. No se documenta paginación RSS; parámetro ?page=17 no produjo contenido histórico diferenciado en la extracción probada. Feed solo resumen; sin asumir API ni scraper.

**Identificadores, productos y versiones:** Synology-SA-YY:NN; CVE-YYYY-NNNN; a veces ZDI-CAN; GUID permalink, severidad/estado, versiones afectadas y versiones corregidas. Puede especificar DSM, BeeStation OS/BSM, paquetes y clientes; CVSS/CWE en ficha cuando se divulga. Alcance IoT dedicado/exhaustividad UNKNOWN.

**Licencia y redistribución:** Conservador: sitio/contenido sujeto a copyright de Synology/licenciantes/usuarios salvo indicación distinta. Website Terms permiten copia limitada para uso personal, informativo y no comercial; prohíben republicación en red/difusión, modificaciones, minería de datos/robots y descargas no expresamente provistas. Sin licencia abierta específica de advisories/RSS verificada ni autorización comercial. No redistribuir contenido sustancial sin autorización escrita y revisión legal. EULA de software no es licencia del contenido. Comercialización, espejo, republicación, redistribución o extracción automatizada: REVIEW_REQUIRED; obtener autorización escrita. Enlace textual no comercial limitado está permitido sujeto a términos; atribución/enlace no reemplaza permiso. No republicar cuerpos completos.

**Valor y limitaciones:** Avisos de proveedor: CVE, severidad, producto/versión y corrección recomendada; RSS útil para detectar publicaciones. Sin descarga completa, API documentada, historial global, paginación, retención, cuotas o cadencia fija verificadas. Publicación tras arreglos y posibles detalles omitidos. Fuente amplia (NAS/DSM y otros productos/software Synology), no catálogo IoT específico. No se ejecutó ni descargó código/PoC; referencias solo metadata.

**Evidencia primaria revisada:**
- <https://www.synology.com/en-global/security/advisory>
- <https://www.synology.com/api/rssfeed/security/en-global>
- <https://www.synology.com/en-global/security/advisory/Synology_SA_26_19>
- <https://www.synology.com/en-global/security/advisory/Synology_SA_24_20>
- <https://global.download.synology.com/download/Document/Software/WhitePaper/Os/DSM/All/enu/Synology_Security_White_Paper_enu.pdf>
- <https://www.synology.com/en-us/company/legal/terms_conditions>
- <https://www.synology.com/en-global/security/advisory?page=17>

### 75. QNAP Security Advisories

**Editor/publicador:** QNAP Systems, Inc.. **Dominio:** qnap.com. **Prioridad propuesta por la ficha:** high. **Confianza:** medium — official index and individual advisory content verified; source delivery mechanisms and content licensing remain unverified.

**URL canónica:** <https://www.qnap.com/en-us/security-advisories>. **Documentación:** <https://www.qnap.com/en-us/security-advisories>.

**Endpoints verificados:**
- <https://www.qnap.com/en-us/security-advisories> — official advisory index/reporting/subscription page; browser-accessible HTML
- <https://www.qnap.com/en-us/security-advisory/qsa-25-40> — verified individual advisory HTML, demonstrating QSA identifier route

**Formatos y acceso:**
- Public HTML pages verified via official QNAP website, no authentication shown for sample advisory
- RSS/API/JSON/XML/CSV/CVRF or bulk export: UNKNOWN; do not infer an API or scraping interface
- Page uses subscriber prompt for latest updates/news; exact subscription mechanics and access boundary UNKNOWN

**Descarga completa:** UNKNOWN. No documented complete corpus download/export verified. Individual advisory page content is accessible as HTML; attachments/download behavior for the full advisory set UNKNOWN.

**Sincronización incremental:** UNKNOWN. No official API, feed, delta token, cursor, or change-notification endpoint verified. Do not implement scraping as an assumed interface.

**Cadencia:** UNKNOWN; no fixed publishing schedule verified. Index invites users to subscribe for latest updates/news but provides no cadence commitment.

**Historial y revisiones:** Individual pages may include explicit revision history. Verified QSA-25-40 lists V1.0 (November 8, 2025) — Published. Historical retention/completeness and revision retrieval mechanism UNKNOWN.

**Límites, autenticación y paginación:** Sample HTML pages load without an observed login requirement. API auth, rate limits, pagination, page-size limits, retention limits, and subscriber-only content boundary UNKNOWN. Index listing mechanics could not be verified from extracted primary-page text.

**Identificadores, productos y versiones:** Sample advisory provides Security ID QSA-25-40, CVE-2025-54167, release date, severity, status, affected product/application versions, fixed versions, recommendation, and revision history. Advisories may concern QNAP NAS/OS, applications, and other products; scope is a family, not a single normalized dataset. IoT coverage/categories and identifier completeness UNKNOWN.

**Licencia y redistribución:** No content-specific open license or permission to reuse advisory text/data was verified. QNAP website Terms of Use assert proprietary rights over products/software/documentation, but do not establish a clear license for redistributing advisory content. Treat content license as UNKNOWN / REVIEW_REQUIRED; do not equate software-client licensing with advisory-content rights. Attribution should identify QNAP Systems, Inc. and link the original advisory, but attribution alone is not permission. Commercial reuse, republication, bulk redistribution, or republishing full advisory text: REVIEW_REQUIRED; obtain written permission/legal review. Store minimal factual metadata and source URL pending review.

**Valor y limitaciones:** High-value primary source for vendor-authored vulnerability notices and remediation; structured fields and revision history visible on sampled advisory. Limits: no verified bulk/feed/API or complete history, no verified cadence/pagination/limits, and content reuse rights unresolved. Do not fetch or execute code/PoCs; this record covers advisory metadata only.

**Evidencia primaria revisada:**
- <https://www.qnap.com/en-us/security-advisories>
- <https://www.qnap.com/en-us/security-advisory/qsa-25-40>
- <https://www.qnap.com/en-us/legal/terms-of-use>

### 76. Amazon Ring security advisories / software-security-update information

**Editor/publicador:** Ring LLC (Amazon affiliate); reporting intake linked to HackerOne. **Dominio:** IoT and connected-home product security. **Prioridad propuesta por la ficha:** medium. **Confianza:** high for the two official Ring pages' stated functions and support table; low/unknown for any advisory-feed completeness, revisions, formats, or reuse rights.

**URL canónica:** <https://ring.com/security>. **Documentación:** <https://ring.com/support/articles/ri2p1/ring-devices-software-security-updates>.

**Endpoints verificados:**
- <https://ring.com/security> — official security issue reporting information; links/references the Ring Bug Bounty Program; not a published advisory feed.
- <https://ring.com/support/articles/ri2p1/ring-devices-software-security-updates> — official product software-security-support date table; not vulnerability advisories.
- <https://hackerone.com/ring> — Ring bounty-program page referenced by Ring; dynamic program interface, not verified as a downloadable advisory archive.

**Formatos y acceso:**
- Human-readable HTML via public HTTPS pages; page content was accessible without authentication during review.
- No official JSON, XML, RSS, CSV, API, bulk export, or machine-readable advisory format verified.
- No authentication is indicated for the public Ring support/security pages; submitting reports uses the linked bounty program and may involve account requirements (details UNKNOWN).

**Descarga completa:** UNKNOWN for an advisory corpus: no corpus or complete advisory-download mechanism identified. The support page is a complete published list/table of device software-update support end dates as rendered, not downloadable advisories.

**Sincronización incremental:** UNKNOWN. No documented delta endpoint, feed, API, cursor, change log, or notification subscription for advisories verified; do not infer scraping or API behavior.

**Cadencia:** UNKNOWN for security advisories. Ring's support table states minimum software-security-update support periods by product, but does not state a publication/update cadence for advisories. Dates depend on purchase channel/new-device purchase as described on the page.

**Historial y revisiones:** No public revision history, versioned snapshots, changelog, or prior revisions verified for the security page or support table. Current Ring privacy notice shows last updated June 5, 2026; that is not advisory-history evidence.

**Límites, autenticación y paginación:** Advisory endpoint limits, pagination, authentication, rate limits, and retention: UNKNOWN; no advisory endpoint found. Public support table is HTML and organized by product categories; pagination or machine retrieval is not documented. HackerOne page is dynamic and its full policy content was not extractable in this check, so program-specific limits/auth remain REVIEW_REQUIRED.

**Identificadores, productos y versiones:** No advisory IDs, CVE mapping, affected/fixed software versions, or vulnerability-specific product/version records were found in the Ring security/support pages reviewed. Support table identifies device product names/generations and minimum support-through dates; it does not provide firmware versions. Privacy notice says Ring may collect device model, serial number, and software version, but these are account/device data, not public advisory identifiers.

**Licencia y redistribución:** Conservative: no separate open license or reuse permission for advisory/support-page content was verified. Ring Terms of Service govern Ring Offerings and user-shared Content; they do not establish an open license to republish Ring's site/advisory content. Treat copied text, page structure, marks, and any third-party content as all-rights-reserved unless counsel verifies permission. This is distinct from the license governing client software, which is UNKNOWN and outside this content-source record. Commercial reuse, republication, mirroring, and bulk redistribution of Ring page content: REVIEW_REQUIRED / no affirmative permission verified. The Terms' grant concerning content shared by a user applies to user-shared content and grants rights to Ring; it is not a license from Ring to downstream catalog users. Attribution is prudent but does not substitute for permission. Link to official sources and store minimal factual metadata unless legal review authorizes more.

**Valor y limitaciones:** Useful official evidence for Ring's reporting channel and product support lifecycle dates across doorbells, cameras, Ring Alarm, accessories, and lighting. This is a broad source group rather than an advisory database: Ring's security page invites issue reports, while its support article lists support commitments; neither is a public vulnerability-advisory corpus. No exploitation instructions or PoC material collected. Do not infer an API or scrape site; use as manually verified reference until a documented feed/archive or reuse terms are confirmed.

**Evidencia primaria revisada:**
- <https://ring.com/security>
- <https://ring.com/support/articles/ri2p1/ring-devices-software-security-updates>
- <https://hackerone.com/ring>
- <https://ring.com/terms>
- <https://ring.com/privacy-notice>

### 77. Google Nest / Google devices security

**Editor/publicador:** Google Devices & Services Security Team / Google Nest. **Dominio:** IoT y hogar conectado. **Prioridad propuesta por la ficha:** medium. **Confianza:** medium

**URL canónica:** <https://support.google.com/product-documentation/answer/10231940?hl=en>. **Documentación:** <https://support.google.com/product-documentation/answer/17071745?hl=en-GB>.

**Endpoints verificados:**
- <https://support.google.com/product-documentation/answer/17071745?hl=en-GB %28boletín Nest, mayo 2026; página de contenido, no API verificada%29> — endpoint revisado; ver limitaciones en la ficha
- <https://support.google.com/product-documentation/answer/16782296?hl=en %28página de agradecimientos; identifica referencias a boletines/archivo%29> — endpoint revisado; ver limitaciones en la ficha
- <https://support.google.com/product-documentation/answer/10231940?hl=en %28tabla de productos, fechas y resultados de validación; página HTML%29> — endpoint revisado; ver limitaciones en la ficha
- <No se verificó endpoint de API, feed, descarga masiva, dataset ni mecanismo de exportación automatizada.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Páginas HTML legibles públicamente; sin autenticación observada en la documentación consultada.
- Boletín presenta tablas HTML con CVE, tipo, severidad, subcomponente y versión de firmware; algunos elementos enlazan resultados de validación en PDF.
- No se constató un formato estructurado descargable (JSON/CSV/XML) ni acceso API.

**Descarga completa:** UNKNOWN. No se documenta descarga completa o paquete integral. El archivo enlaza boletines individuales; una captura automatizada o raspado no se asume autorizado ni se recomienda sin confirmar condiciones y políticas aplicables.

**Sincronización incremental:** No documentado; no se verificaron deltas, cursor, paginación técnica, API ni notificaciones. Los boletines son publicaciones separadas; sincronización automática UNKNOWN.

**Cadencia:** No hay cadencia fija de publicación documentada en las páginas revisadas. Tabla de soporte indica que Nest connected home devices reciben actualizaciones automáticas de seguridad durante al menos 5 años desde su fecha de venta en Google Store de EE. UU.; esto describe soporte de producto, no frecuencia de boletines.

**Historial y revisiones:** Página de boletín consultada es mayo 2026 y refiere archivo de boletines pasados. Archivo/índice oficial localizado: https://support.google.com/product-documentation/answer/16782296?hl=en; el contenido consultado de agradecimientos enumera años 2023–2026 y CVE, pero no proporciona aquí un inventario completo/versionado de revisiones. Fecha de modificación/revisión del boletín y política de retención: UNKNOWN.

**Límites, autenticación y paginación:** Páginas consultadas accesibles sin inicio de sesión. Límite de solicitudes, robots/automatización, paginación de archivo y reglas para descarga automatizada: UNKNOWN; no inferirlas ni implementar scraping/API. El alcance del boletín son vulnerabilidades que afectaron previamente dispositivos conectados Nest y que ya fueron abordadas; no equivale a inventario general de todos los productos Google ni a feed de vulnerabilidades activas.

**Identificadores, productos y versiones:** Identificadores: CVE conforme al estándar CVE; severidad según CVSS; tipo abreviado (RCE, EoP, ID, DoS, N/A), dispositivo/familia, componente/subcomponente y versión de firmware. Ejemplo del boletín: Speakers, firmware 3.78.526062. Tabla separada incluye productos, fechas de lanzamiento y fin mínimo de 5 años de actualizaciones; alcance abarca familias Google/Nest de hogar, y algunos Chromecast/Google TV. No se confirmó esquema estable de identificadores internos ni cobertura universal.

**Licencia y redistribución:** Conservador: REVIEW_REQUIRED para copiar, redistribuir o reutilizar comercialmente texto/tablas/PDF del boletín. No se encontró licencia abierta específica para el contenido editorial Nest. Términos de Google dicen que el contenido de Google conserva sus derechos de propiedad intelectual; esos términos no conceden licencia general de republicación. CVE/CVSS y hechos pueden tener tratamiento distinto al texto expresivo; evaluar por separado y con asesoría jurídica. No confundir la licencia del software cliente (si lo hubiera; aquí no se identificó cliente) con la licencia del contenido fuente. Citar URL, nombre de Google y fecha de consulta en notas/enlaces; atribución no sustituye permiso. Evitar reproducción sustancial, republicación de PDF, mirror, redistribución comercial o publicación de contenido derivado hasta confirmar permisos/licencia aplicable; hechos mínimos y referencias CVE pueden registrarse sujeto a revisión jurídica. Términos prohíben abuso/interferencia y automatización que viole instrucciones machine-readable; no se verificaron reglas específicas de robots para estas páginas.

**Valor y limitaciones:** Fuente primaria útil para avisos históricos corregidos, CVE, severidad, componente afectado, firmware y estado/fechas de soporte de productos de hogar Google/Nest. Grupo amplio: esta ficha se limita a boletines de seguridad Nest y página de actualizaciones/validación; no incluye telemetría, configuración, API de gestión de hogares, feeds de explotación ni todos los boletines Android/Google. La documentación observada dice vulnerabilidades del boletín ya abordadas y OTA iniciadas en junio de 2023. No ejecutar PoC ni descargar código; no se investigaron más que metadatos de referencias de explotación.

**Evidencia primaria revisada:**
- <https://support.google.com/product-documentation/answer/17071745?hl=en-GB>
- <https://support.google.com/product-documentation/answer/16782296?hl=en>
- <https://support.google.com/product-documentation/answer/10231940?hl=en>
- <https://policies.google.com/terms?hl=en-US>
- <https://about.google/appsecurity/>

### 78. Samsung Mobile Security advisories — SmartThings app entries (limited scope)

**Editor/publicador:** Samsung Electronics Co., Ltd. (Samsung Mobile Security). **Dominio:** IoT / hogar conectado (solo avisos aplicables a la aplicación SmartThings publicados dentro de Samsung Mobile Security; no equivale al universo de seguridad de SmartThings, hubs ni dispositivos domésticos). **Prioridad propuesta por la ficha:** medium — fuente primaria útil para vulnerabilidades de la aplicación SmartThings, pero cobertura de hogar/IoT incompleta y condiciones de reutilización no abiertas/verificadas.. **Confianza:** media para existencia, acceso público, formato HTML y datos de la entrada SmartThings; baja/UNKNOWN para descarga completa, sincronización, límites, cadencia específica, archivo exhaustivo y licencia de contenido.

**URL canónica:** <https://security.samsungmobile.com/>. **Documentación:** <https://security.samsungmobile.com/serviceWeb.smsb>.

**Endpoints verificados:**
- <https://security.samsungmobile.com/> — portal oficial y acceso a Security Updates Detailed View
- <https://security.samsungmobile.com/serviceWeb.smsb> — página de detalle/avisos; se verificó una entrada SmartThings: SVE-2026-2076 (CVE-2026-21084), resolved version 1.8.47.24

**Formatos y acceso:**
- HTML legible en navegador; avisos estructurados como texto con categoría, identificador Samsung SVE, CVE cuando corresponde, versión corregida, resumen y a veces reconocimiento.
- No se verificó feed, API pública, JSON, XML, CSV, RSS ni mecanismo de descarga masiva.

**Descarga completa:** UNKNOWN. No se encontró opción oficial documentada para descarga completa/bulk de avisos ni se intentó inferir endpoints o scraping.

**Sincronización incremental:** UNKNOWN. No se documentan deltas, cursor, API incremental, webhook o protocolo de sincronización. La página de detalle expone avisos, pero un método automático de sincronización requiere verificación/autorización separada.

**Cadencia:** La portada describe actualizaciones de aplicaciones/PC 'as needed'; no publica calendario fijo de SmartThings. Cadencia específica de entradas SmartThings: UNKNOWN.

**Historial y revisiones:** La página de detalle muestra metadatos de revisión por boletín; en la captura consultada aparece Version 1.0, Aug 4, 2026, Bulletin published. No se verificó un archivo completo de revisiones o historial inmutable, ni retención histórica garantizada.

**Límites, autenticación y paginación:** El contenido visible es accesible públicamente en HTML sin autenticación observada. Samsung Account se requiere para enviar reportes de vulnerabilidad, no se verificó como requisito para leer avisos. Límites de tasa, paginación, completitud de archivo y SLA: UNKNOWN. No inferir ni usar endpoints no documentados.

**Identificadores, productos y versiones:** Identificadores visibles Samsung SVE-YYYY-NNNN y CVE cuando asignado; la entrada comprobada identifica SmartThings, CVE-2026-21084, SVE-2026-2076 y versión corregida 1.8.47.24, con texto de impacto y corrección. No es un inventario de dispositivos SmartThings/hubs ni matriz completa de versiones/modelos; otros identificadores de producto: UNKNOWN.

**Licencia y redistribución:** REVIEW_REQUIRED para reutilizar el contenido. El aviso es material editorial de Samsung; no se verificó licencia abierta ni permiso explícito de extracción, republicación o reutilización comercial. No confundir las licencias de software/SDK cliente de SmartThings con los derechos del texto, metadatos editoriales, marcas o diseño de estos avisos. Tratar contenido como copyright reservado salvo autorización o base legal validada; conservar solo metadatos mínimos y enlaces hasta revisión legal. No se verificó permiso para redistribución, publicación de copias sustanciales o uso comercial; REQUIERE revisión/permiso de Samsung para esos usos. Para indexación interna conservadora, almacenar identificadores, fechas/versiones/resumen mínimo necesario y URL de origen; no republicar texto íntegro, capturas ni marcas/logotipos. Atribuir 'Samsung Mobile Security / Samsung Electronics' y enlazar fuente si se cita, sujeto a revisión legal; atribución por sí sola no concede licencia.

**Valor y limitaciones:** Valor: avisos primarios de Samsung Mobile pueden aportar CVE/SVE, versión corregida y resumen de vulnerabilidad de la app SmartThings. Limitación material: fuente estrecha y orientada a Samsung Mobile; no acredita cobertura de ecosistema SmartThings, hubs, firmware IoT, integraciones ni todos los avisos Samsung. Evidencia confirmada solo para la categoría Android Applications Updates. No ejecutar ni descargar PoCs/código; las referencias de explotación se limitarán a metadatos de avisos.

**Evidencia primaria revisada:**
- <https://security.samsungmobile.com/>
- <https://security.samsungmobile.com/serviceWeb.smsb>
- <https://security.samsungmobile.com/securityReporting.smsb>
- <https://www.samsung.com/us/terms/>

### 79. LG Product Security Advisories (LG PSRC)

**Editor/publicador:** LG Electronics, LG Product Security Response Center (PSRC). **Dominio:** Electrónica de consumo LG — avisos de seguridad de productos y servicios. **Prioridad propuesta por la ficha:** medium — fuente primaria relevante para seguridad de productos LG; integración automática en espera de verificación funcional/legal y de formatos.. **Confianza:** medium respecto a identidad del publisher, finalidad y categorías; baja/UNKNOWN respecto a cobertura actual del contenido, descarga, estructura, historial, límites y derechos de reutilización.

**URL canónica:** <https://lgsecurity.lge.com/>. **Documentación:** <https://www.lg.com/global/newsroom/news/statements/product-security-incident-response/>.

**Endpoints verificados:**
- <https://lgsecurity.lge.com/> — portal oficial LG PSRC
- <https://lgsecurity.lge.com/bulletins/mobile> — boletines móviles (ruta listada oficialmente)
- <https://lgsecurity.lge.com/bulletins/tv> — boletines TV (ruta listada oficialmente)
- <https://lgsecurity.lge.com/bulletins/idproducts> — boletines ID Products (ruta listada oficialmente)
- <https://lgsecurity.lge.com/bulletins/homeappliance> — boletines de electrodomésticos (ruta listada oficialmente)
- <No se verificó endpoint descargable ni interfaz de API; no inferir URL o mecanismo de consulta.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Acceso público vía páginas HTML web; navegador visual mostró cabecera y pie, pero contenido dinámico/tabla de avisos no se extrajo en la sesión de investigación.
- Formatos de avisos/adjuntos: UNKNOWN; no se verificó JSON, CSV, XML, RSS, PDF ni feed.
- La página institucional de 2016 describe avisos y actualizaciones sobre productos móviles y vulnerabilidades Android, pero no acredita el formato actual.

**Descarga completa:** UNKNOWN. No se encontró ni verificó una descarga completa, exportación, archivo histórico descargable o índice de todos los avisos. No proponer scraping ni endpoint no documentado.

**Sincronización incremental:** UNKNOWN. No se documentan deltas, feed, cursor, marcas temporales de sincronización ni método de sincronización incremental; no inferir API/scraping.

**Cadencia:** El aviso oficial institucional de 2016 dice que el sitio publicará regularmente boletines y actualizaciones para seguridad móvil. Las páginas de boletines actuales describen publicación periódica (texto indexado por buscador); intervalo/SLA exacto UNKNOWN.

**Historial y revisiones:** UNKNOWN. El sitio actual y las páginas de categoría están públicamente direccionables, pero no se verificó historial archivado, versiones/revisiones de avisos, timestamps de modificación ni política de retención. Revisión de esta ficha: 2026-11-14.

**Límites, autenticación y paginación:** Las páginas oficiales enlazadas son públicamente accesibles sin que se solicitara autenticación para cargar el portal; la página muestra enlace Sign in, no se pudo determinar si alguna función depende de cuenta. Paginación, filtros, límites/rate limits y cobertura detrás de login: UNKNOWN; no se observó tabla de avisos en extracción/browser render. Categorías separadas: mobile, TV, ID Products, home appliance; su alcance no se debe combinar como un endpoint único asumido.

**Identificadores, productos y versiones:** UNKNOWN como esquema exhaustivo. La nota oficial de 2016 menciona vulnerabilidades Android ordenadas por severidad (críticas, altas, moderadas, bajas); no documenta aquí campos de identificador ni cobertura actual. CVE, fecha, producto/modelo, versión afectada/corregida y referencias deben verificarse individualmente por aviso; no se verificó formato consistente.

**Licencia y redistribución:** Conservador: REVIEW_REQUIRED. El pie del portal indica copyright © LG Electronics; no se localizó una licencia abierta explícita para el texto de avisos. No confundir licencia del contenido con licencias de software, firmware o herramientas cliente. Almacenamiento y uso internos mínimos para referencia/metadata sujetos a revisión legal; no reproducir texto completo sin permiso/licencia verificada. REVIEW_REQUIRED. Sin autorización expresa verificada para redistribución, republicación, uso comercial o publicación de copias/feeds de avisos. Mantener metadatos descriptivos y enlaces oficiales; solicitar autorización/licencia a LG antes de publicar texto completo o redistribuir contenido. Atribución recomendada: LG Electronics / LG Product Security Response Center, enlace al aviso original; atribución no sustituye permiso.

**Valor y limitaciones:** Fuente primaria del PSRC para notificaciones de seguridad de varias líneas de producto/servicios LG. El registro se limita a una ficha de fuente agregada; rutas de categorías son componentes diferenciados, no endpoints de ingestión verificados. No hay evidencia verificada de descarga integral, delta, API, formatos, esquema de datos o histórico de revisiones; la extracción dinámica impidió examinar avisos concretos. Metadatos de explotación, si se capturan en el futuro, deben limitarse a referencias/identificadores y no incluir código/PoC.

**Evidencia primaria revisada:**
- <https://lgsecurity.lge.com/>
- <https://lgsecurity.lge.com/bulletins/mobile>
- <https://lgsecurity.lge.com/bulletins/tv>
- <https://lgsecurity.lge.com/bulletins/idproducts>
- <https://lgsecurity.lge.com/bulletins/homeappliance>
- <https://www.lg.com/global/newsroom/news/statements/product-security-incident-response/>

### 80. Samsung TV security advisories / Security Updates

**Editor/publicador:** Samsung Electronics; Samsung Security for Smart TV, Audio and Displays. **Dominio:** Consumer electronics security advisories. **Prioridad propuesta por la ficha:** medium. **Confianza:** high for official page, exposed fields, scope and stated support periods; low/UNKNOWN for API, bulk access, cadence, revision semantics and content reuse rights

**URL canónica:** <https://security.samsungtv.com/securityUpdates>. **Documentación:** <https://security.samsungtv.com/>.

**Endpoints verificados:**
- <https://security.samsungtv.com/securityUpdates> — public security update list, opened successfully
- <https://security.samsungtv.com/post> — public dated Security Post archive, opened successfully
- <https://www.samsung.com> — firmware download location linked by Samsung; exact TV download endpoints UNKNOWN

**Formatos y acceso:**
- Human-readable web page (HTML rendered as text); access public, no login observed
- Structured API/feed or bulk-export format UNKNOWN; do not infer or scrape undocumented endpoints

**Descarga completa:** Advisory content can be read from the public updates page; no complete export/download mechanism for advisory corpus was documented or verified. Samsung directs users to samsung.com for firmware downloads; those binary firmware files are separate from advisory content.

**Sincronización incremental:** UNKNOWN. No documented API, RSS/feed, delta token, pagination contract, or change endpoint verified. Manual review of public update page and dated posts only; do not assume scraping is authorized or stable.

**Cadencia:** UNKNOWN / no fixed advisory publication schedule verified. Samsung says delivery time for patches varies by region and model; post dated 2026-06-01 states eligible 2023+ TV/monitor products receive security updates for 7 years, other listed TV/monitor/audio products 5 years.

**Historial y revisiones:** Security Updates page contains historical SVE entries reaching at least 2018, with CVE identifiers and some product/model coverage; Security Post archive has dated notices (including 2026-06-01, 2024-04-29, 2023-02-02, 2021-03-18). Revision/change log, stable snapshots, and deletion policy UNKNOWN.

**Límites, autenticación y paginación:** Public page access; no authentication observed. Page contains extensive history but no documented pagination or per-page limits; technical response-size/export limits UNKNOWN. Patch delivery timing varies by region and model. Do not infer API or automated scraping permission.

**Identificadores, productos y versiones:** Uses Samsung Vulnerabilities and Exposures identifiers (SVE-YYYY-NNNNN), sometimes paired with CVE IDs. Advisories may specify weakness, patch information, update models/year groups and TV software/model codes. Affected/fixed firmware-version fields are inconsistently present or UNKNOWN; verify per entry and official Samsung support page.

**Licencia y redistribución:** REVIEW_REQUIRED. No explicit license or reuse grant for advisory-page content verified. Treat content separately from firmware/software: no assumed open license, database rights waiver, or redistribution permission. Samsung privacy policy is not a content license. Conservative: store source URLs, identifiers, dates and minimal factual metadata with attribution to Samsung; link to original rather than republish full advisory text. Commercial use, bulk copying, republication, derivative database distribution, and firmware redistribution require legal review/permission. Software/firmware terms are separate and not established by this advisory source.

**Valor y limitaciones:** Primary Samsung source for security notices across Smart TV, audio and displays, with historical SVE/CVE references and some update model codes. Broad scope includes non-TV consumer electronics and in some entries MagicINFO; this record should be treated as the TV/security-updates page, filtering product relevance manually. No verified machine-readable interface or complete downloadable corpus.

**Evidencia primaria revisada:**
- <https://security.samsungtv.com/>
- <https://security.samsungtv.com/securityUpdates>
- <https://security.samsungtv.com/post>
- <https://security.samsungtv.com/privacyPolicy>
- <https://www.samsung.com>

### 81. Sony product security advisories (consumer electronics)

**Editor/publicador:** Sony Group Corporation / Sony Electronics support (individual content ownership UNKNOWN). **Dominio:** sony.com. **Prioridad propuesta por la ficha:** medium. **Confianza:** medium for existence/content of cited pages and described reporting channel; low for archive coverage, cadence, machine access, and reuse rights.

**URL canónica:** <https://www.sony.com/en/SonyInfo/product_security/>. **Documentación:** <https://www.sony.com/en/SonyInfo/product_security/>.

**Endpoints verificados:**
- <https://www.sony.com/en/SonyInfo/product_security/> — Sony product-security overview and links to reporting programs
- <https://secure.sony.com/> — Secure@Sony reporting-program overview
- <https://www.sony.com/electronics/support/articles/00017539> — example Sony/VAIO security advisory article
- <https://www.sony.com/electronics/support/articles/00152621> — example Sony support security notice

**Formatos y acceso:**
- Human-readable HTML pages, publicly reachable without authentication in checked examples
- No documented advisory API, RSS/Atom feed, bulk endpoint, machine-readable format, or download facility verified

**Descarga completa:** UNKNOWN; no complete corpus export or full-download mechanism documented or verified.

**Sincronización incremental:** UNKNOWN; no delta, cursor, change feed, or synchronization interface documented. Do not infer scraping/API use.

**Cadencia:** UNKNOWN for advisory publication. Sony describes ongoing security processes, but no advisory cadence or service-level publication schedule was found.

**Historial y revisiones:** UNKNOWN for advisory archive completeness and revision history. Individual support articles are accessible by article ID; the checked pages do not establish a comprehensive historical index or revision log.

**Límites, autenticación y paginación:** Checked HTML pages require no login. API authentication, rate limits, pagination, and corpus limits: UNKNOWN; no API documented. HackerOne is a vulnerability reporting workflow, not a verified public advisory feed.

**Identificadores, productos y versiones:** Some individual notices identify Sony support article IDs, affected models/software and versions, update names/file names, and sometimes an external vulnerability/advisory reference. Example VAIO notice lists affected component versions and update filenames. CVE presence/consistency across Sony notices: UNKNOWN.

**Licencia y redistribución:** REVIEW_REQUIRED. No explicit license or reuse permission for advisory/support-page content was found in reviewed primary sources. Treat content as copyrighted; do not assume software-download terms grant rights to republish the separate advisory content. Commercial reuse, republication, mirroring, bulk extraction, and public display: REVIEW_REQUIRED; obtain permission/legal review. Attribute Sony and link to the original page if quoting is separately approved; no blanket attribution or redistribution license verified. Do not redistribute client software, patches, or binaries as part of this source record.

**Valor y limitaciones:** Useful primary-source notices for particular Sony products, impact, affected configurations/versions, and remediation. This is a broad publisher/source grouping, not a verified structured feed. Coverage, completeness, stable indexing, machine access, and update history are unverified; sampled Sony pages can also discuss third-party vulnerabilities rather than Sony-authored product flaws.

**Evidencia primaria revisada:**
- <https://www.sony.com/en/SonyInfo/product_security/>
- <https://secure.sony.com/>
- <https://www.sony.com/electronics/support/articles/00017539>
- <https://www.sony.com/electronics/support/articles/00152621>
- <https://hackerone.com/sony>
- <https://www.sony.com/en/SonyInfo/procurementinfo/software/>

### 82. Xiaomi Product Security Center — Security Bulletins

**Editor/publicador:** Xiaomi Communications Co., Ltd. (Xiaomi; legal publisher entity for this specific portal: UNKNOWN). **Dominio:** consumer electronics / product security. **Prioridad propuesta por la ficha:** medium. **Confianza:** medium — official portal and sample listing/detail/policy pages checked; technical access contract, completeness, and reuse rights remain unverified.

**URL canónica:** <https://trust.mi.com/misrc/bulletins>. **Documentación:** <https://trust.mi.com/misrc>.

**Endpoints verificados:**
- <https://trust.mi.com/misrc/bulletins> — official bulletin listing (verified).
- <https://trust.mi.com/misrc/bulletins/advisory?cveId=558> — verified example detail route; cveId value 558 corresponds to displayed MiSVD-2025-558 / CVE-2024-45361.
- <https://trust.mi.com/misrc/updates> — official security updates section; phone and IoT subpages are separate components, not included as separately catalogued feeds.

**Formatos y acceso:**
- Public human-readable HTML pages; official pages are accessible without observed login for browsing.
- Listing renders advisory/notice headings and records; detail page exposes fields including internal ID, CVE ID, CVSS score, publish date, last update, description/impact, affected scope/remediation, acknowledgement, revision, disclaimer.
- No official JSON, XML, CSV, RSS, API specification, or downloadable dataset verified; do not infer API or scraping access.

**Descarga completa:** UNKNOWN. No official bulk export or complete archive download was verified; individual browser-accessible HTML advisory pages are observed. The listing shows numbered page controls, but page count/loading behavior and exhaustive coverage were not fully verified.

**Sincronización incremental:** UNKNOWN. No documented feed, cursor, stable update API, delta protocol, or change notification endpoint found. Detail pages include a Last Update field, but that does not establish an incremental synchronization mechanism.

**Cadencia:** UNKNOWN for security advisories/notices. Xiaomi says it publishes security information regularly; no fixed bulletin schedule verified. Phone/IoT security update support pages are distinct and do not establish advisory cadence.

**Historial y revisiones:** Individual details expose Last Update and Revision labels, but revision values/history behavior were not verified. Listing contains records at least from 2018 through 2025 in the observed rendered view; this is not proof of a complete archive. Example listing record MiSVD-2025-558 / CVE-2024-45361 published 2025-03-27. No reliable archival snapshot or versioned history verified.

**Límites, autenticación y paginación:** Browsing the public pages required no observed authentication. No published rate limits, access limits, pagination contract, stable ordering guarantee, or API terms were verified. Listing visibly renders page controls (example 7 for advisory list and 1 for notices), but page navigation semantics and total page counts are UNKNOWN. Avoid automated collection absent explicit authorization/terms review.

**Identificadores, productos y versiones:** Observed identifiers include Xiaomi internal MiSVD-YYYY-NNN and MiSIN-YYYY-NNN, CVE IDs where assigned, CVSS scores, publication dates, titles, and affected-scope/remediation fields. Detail page includes product/affected-scope information, but completeness and version granularity vary/UNKNOWN. Product-support page separately lists device names and security-update end-of-life dates; it is not the advisory feed.

**Licencia y redistribución:** REVIEW_REQUIRED. No explicit license or permission granting reuse of advisory content was verified. Detail-page disclaimer states information is reference-only, at user's own risk, and disclaims warranties/liability; it is not a content reuse license. Conservatively treat content as copyrighted/all rights reserved unless Xiaomi grants permission or counsel confirms applicable rights. Commercial reuse, republication, mirroring, bulk redistribution, and public display permission: UNKNOWN / REVIEW_REQUIRED. Attribution does not itself grant a license. If limited references are used after legal review, attribute Xiaomi, retain original advisory URL and identifiers, and avoid republishing full text; obtain permission for substantive redistribution/publication.

**Valor y limitaciones:** Primary-source vulnerability notices for Xiaomi consumer products/services with identifiers, severity, dates, descriptions, affected scope, and remediation fields; useful for vulnerability intelligence and product-risk triage. Coverage spans advisory and notice content and multiple product classes. Limitations: no verified structured feed or bulk download; unclear completeness, pagination and historical revisions; content reuse rights unresolved. Keep this record scoped to the bulletin source; device security update/support pages are related but distinct.

**Evidencia primaria revisada:**
- <https://trust.mi.com/misrc>
- <https://trust.mi.com/misrc/bulletins>
- <https://trust.mi.com/misrc/bulletins/advisory?cveId=558>
- <https://trust.mi.com/misrc/response>
- <https://trust.mi.com/misrc/updates/detail>
- <https://trust.mi.com/misrc/updates/phone>
- <https://www.mi.com/global/support/faq/details/KA-348478/>

### 83. TP-Link Kasa / Tapo security advisories

**Editor/publicador:** TP-Link Corporation Limited. **Dominio:** IoT y hogar inteligente; seguridad de dispositivos TP-Link. **Prioridad propuesta por la ficha:** high. **Confianza:** media para existencia, contenido HTML público y ejemplos; baja para integridad histórica, automatización, formatos de exportación y derechos de reutilización.

**URL canónica:** <https://www.tp-link.com/us/product-security/security-advisory/>. **Documentación:** <https://www.tp-link.com/baltic/product-security/>.

**Endpoints verificados:**
- <https://www.tp-link.com/us/product-security/security-advisory/> — portal de advisories; documento visible informa 139 registros y 10 por página, pero no expone en HTML extraído sus mecanismos internos.
- <https://www.tp-link.com/us/support/faq/5352/> — advisory Tapo C210 con CVE, versión HW/firmware afectada y corregida.
- <https://www.tp-link.com/uy/support/faq/3722/> — declaración conjunta Tapo/Kasa con CVE e historial de revisiones.

**Formatos y acceso:**
- HTML público navegable, portal y páginas FAQ/advisory; sin autenticación aparente para páginas examinadas.
- Formato de descarga/exportación estructurado (JSON, CSV, XML, RSS): UNKNOWN.
- Acceso automatizado/API documentada: UNKNOWN; no inferir endpoint ni scraping.

**Descarga completa:** UNKNOWN. Portal muestra paginación y 139 elementos; descarga completa o exportación documentada no verificada.

**Sincronización incremental:** UNKNOWN. No se encontró documentación primaria de feed, cursor, delta, API ni mecanismo de sincronización incremental.

**Cadencia:** Sin calendario fijo público verificado. Política dice que se emiten advisories bajo condiciones de severidad crítica/remediación disponible y casos de explotación activa o preocupación pública; las soluciones suelen tardar hasta 90 días, a veces más. Esto no establece cadencia de publicación de catálogo.

**Historial y revisiones:** Algunas páginas incluyen Revision History, por ejemplo el aviso Tapo/Kasa registra publicación 2023-08-23 y actualizaciones 2023-09-12 y 2024-09-10. No está verificado un historial completo/global, changelog del portal ni retención/versionado uniforme.

**Límites, autenticación y paginación:** Portal público; indica 1–10 de 139 y control de paginación. Límites técnicos, autenticación requerida para volumen, rate limits y número máximo de páginas: UNKNOWN. No se documentan endpoints de paginación en la página consultada.

**Identificadores, productos y versiones:** Avisos pueden incluir CVE, nombre/modelo de producto, versión de hardware, firmware afectado y versión corregida (ej. Tapo C210 V3.6, corregido V3.6_1.2.7 Build 260818). Cobertura incluye referencias explícitas a Tapo y Kasa; esquema uniforme/campos obligatorios: UNKNOWN. App y firmware pueden tratarse en el mismo advisory.

**Licencia y redistribución:** REVIEW_REQUIRED. No se verificaron términos/licencia que concedan derechos de reutilización del texto de advisories. La política sobre producto/firmware y software cliente no equivale a licencia del contenido editorial de advisories. Tratar el contenido como protegido y conservar solo metadata factual hasta revisión legal. No asumir autorización para republicar o redistribuir advisory completo, descargar masivamente, usar comercialmente o publicar copias. Atribuir TP-Link y enlazar la página primaria; revisión legal necesaria para republicación, derivados sustanciales, redistribución comercial o publicación de texto íntegro. No ejecutar ni descargar PoCs/código.

**Valor y limitaciones:** Fuente primaria útil para conocer vulnerabilidades reconocidas por fabricante, CVE, modelos/versiones afectados y mitigaciones. Grupo amplio con avisos Kasa/Tapo dentro de un portal TP-Link general: limitar esta ficha a advisories de productos Kasa/Tapo; otros productos quedan fuera. El portal dinámico no documenta interfaces de extracción ni exhaustividad histórica verificable.

**Evidencia primaria revisada:**
- <https://www.tp-link.com/us/product-security/security-advisory/>
- <https://www.tp-link.com/baltic/product-security/>
- <https://www.tp-link.com/us/support/faq/5352/>
- <https://www.tp-link.com/uy/support/faq/3722/>

### 84. DJI Security Response Center (DSRC) — programa de reporte de vulnerabilidades de productos DJI

**Editor/publicador:** SZ DJI Technology Co., Ltd. (según términos oficiales). **Dominio:** Drones, hardware de consumo/empresa, aplicaciones y servicios DJI; alcance indicado por políticas DSRC. **Prioridad propuesta por la ficha:** Alta para conocer el canal oficial y las reglas de disclosure; baja/no aplicable como fuente automatizable de advisories públicos hasta que DJI documente un feed/dataset y derechos de reutilización.. **Confianza:** Alta en contenido de política y restricciones presentes en páginas oficiales consultadas; UNKNOWN en API, dataset, descarga completa, paginación, auth técnica, límites, cadencia de advisories públicos, licencia abierta e historial de revisiones.

**URL canónica:** <https://security.dji.com/en>. **Documentación:** <https://security.dji.com/en/guidelines>.

**Endpoints verificados:**
- <https://security.dji.com/en> — portal público DSRC; indica recepción de reportes y enlaza política/proceso
- <https://security.dji.com/en/guidelines> — política/guía oficial del programa
- <https://security.dji.com/en/before-submit> — términos oficiales del programa
- <mailto:bugbounty@dji.com> — canal de reporte publicado en la guía

**Formatos y acceso:**
- Páginas HTML públicas en inglés; también existe navegación localizada (formatos/locales adicionales: REVIEW_REQUIRED).
- Reportes de vulnerabilidad enviados al portal tras aceptación de términos o al correo publicado; no son datos abiertos.

**Descarga completa:** UNKNOWN para un conjunto descargable de avisos/advisories de vulnerabilidades de productos. El portal consultado ofrece canal para enviar reportes, no un dump público completo ni exportación documentada. No se infiere descarga automatizada.

**Sincronización incremental:** UNKNOWN / no documentado. No se verificó API, feed, deltas ni mecanismo de sincronización; no inferir scraping.

**Cadencia:** Sin cadencia fija documentada para publicaciones públicas de vulnerabilidades. La página External Product Security Officer indica iniciativas periódicas cuando surgen, anunciadas por correo a participantes invitados; esto no constituye cadencia de un feed.

**Historial y revisiones:** La guía/términos accesibles no exponen historial de revisiones ni changelog verificable. Anuncios históricos de recompensas son publicaciones editoriales separadas; ejemplo: agosto–noviembre de 2025 publicado el 12-12-2025. El programa se estableció en agosto de 2017 según ese anuncio.

**Límites, autenticación y paginación:** No se publica documentación de API, autenticación de API, paginación, cuotas ni límites de descarga. El envío requiere aceptación de términos y puede requerir cuenta/portal; requisitos exactos de sesión y autenticación: REVIEW_REQUIRED. Reportes sujetos a evaluación y confidencialidad. No asumir acceso anónimo a datos internos.

**Identificadores, productos y versiones:** No hay esquema de registros públicos de advisories ni IDs/versiones de vulnerabilidad documentado. La política pide que los reportes identifiquen producto/modelo y versiones afectadas (p. ej. firmware, OS, componente), sin publicar un dataset consultable. El anuncio editorial usa identificador DBBP25-03. Alcance indicado incluye productos DJI activos en mantenimiento, dominios y aplicaciones enumerados en la guía; las listas cambian y hay diferencias entre guía y términos, verificar versión vigente.

**Licencia y redistribución:** REVIEW_REQUIRED para reutilización del contenido. No se encontró licencia abierta que conceda derechos de extracción, republicación o uso comercial de los reportes/contenido. Términos del programa restringen copiar, modificar, publicar, distribuir o crear derivados del contenido protegido por DJI sin autorización; tratar reportes y material del sitio como propietario/confidencial hasta aclaración o permiso escrito. Esto es distinto a cualquier licencia de software cliente, que no se verificó ni aplica como licencia de contenido. No redistribuir reportes, detalles de vulnerabilidad ni contenido derivado sin autorización escrita. Guía exige confidencialidad y prohíbe divulgar detalles salvo autorización previa por escrito; si se autoriza, exige embargo de al menos 30 días desde remediación completa y redacción de datos sensibles. Términos restringen publicar/distribuir contenido DJI protegido sin autorización. Atribución bibliográfica recomendada: DJI / SZ DJI Technology Co., Ltd., título y URL oficial; la atribución no concede permiso de republicación. Uso comercial/publicación: REVIEW_REQUIRED, solicitar autorización escrita.

**Valor y limitaciones:** Fuente primaria de alta relevancia para reportar vulnerabilidades de drones/productos DJI, conocer alcance, requisitos y proceso. No es, según lo verificado, una fuente pública de inteligencia descargable: no ofrece formato de advisory, endpoint de API, feed, archivo completo o historial de revisiones verificables. No capturar ni redistribuir reportes privados; referencias externas de explotación solo como metadata si se catalogan aparte.

**Evidencia primaria revisada:**
- <https://security.dji.com/en>
- <https://security.dji.com/en/guidelines>
- <https://security.dji.com/en/before-submit>
- <https://security.dji.com/en/post/announcement-34>
- <https://security.dji.com/en/guidelines/products>
- <https://security.dji.com/en/product-test>

### 85. Parrot drone security advisories (no verified central catalog)

**Editor/publicador:** Parrot Drones (publisher); individual historical security research also published by independent researchers. **Dominio:** Product security / UAVs. **Prioridad propuesta por la ficha:** Low for automated vulnerability-feed ingestion; moderate for manually curated source discovery/reference.. **Confianza:** High that the cited Parrot pages are official and that no central advisory feed was verified in this research; low/UNKNOWN on completeness of Parrot’s public advisory publishing and rights terms.

**URL canónica:** <https://www.parrot.com/en/drones/anafi-ai/technical-documentation/cybersecurity>. **Documentación:** <https://www.parrot.com/en/drones/anafi-ai/technical-documentation/cybersecurity>.

**Endpoints verificados:**
- <https://www.parrot.com/en/drones/anafi-ai/technical-documentation/cybersecurity> — official ANAFI Ai cybersecurity product documentation; not an advisory endpoint
- <https://www.parrot.com/en/newsroom/ff6-audit> — official 2020 FreeFlight 6 security/privacy audit announcement; not an advisory feed
- <https://www.tenable.com/security/research/tra-2019-22> — independent Tenable advisory for Parrot Anafi; not Parrot-published

**Formatos y acceso:**
- Official Parrot pages are accessible as public HTML/web pages in a browser; cybersecurity page links to technical documentation download, but a downloadable advisory corpus was not verified.
- No official JSON, XML, CSV, RSS, API, archive index, or advisory-specific endpoint verified.
- Independent Tenable example is a public HTML advisory page.

**Descarga completa:** UNKNOWN / not verified: no official complete advisory archive or bulk download identified. The linked ANAFI Ai technical-documentation download is product documentation, not an advisory archive.

**Sincronización incremental:** UNKNOWN / not verified: no official feed, delta mechanism, pagination contract, API, or change log for advisories found. Do not infer scraping or an API.

**Cadencia:** UNKNOWN: no documented cadence for Parrot-published public advisories verified. Parrot’s 2021 bug-bounty announcement describes private-then-public program phases, not a release cadence for advisories.

**Historial y revisiones:** No official advisory revision history/archive verified. Official Parrot pages found include a 2020 audit announcement; independent Tenable page records two CVEs and a disclosure timeline heading, but is not Parrot’s publication record. Revision/update semantics UNKNOWN.

**Límites, autenticación y paginación:** Pages inspected are publicly readable without sign-in; this does not establish access terms for linked downloads. No rate limits, authentication contract, pagination, or API limits documented/verified. UNKNOWN beyond those pages.

**Identificadores, productos y versiones:** Official documentation covers ANAFI Ai and describes Secure Element, signed software updates, TLS/DTLS/SRTP, and other security design features; it is not a vulnerability record. Historical independent Tenable advisory identifies CVE-2019-3944 and CVE-2019-3945, Parrot Anafi firmware versions prior to 1.5.0, with upgrade recommendation 1.5.0 or later. These are metadata references only; no PoC/code retrieved. Parrot-specific advisory IDs/schema: UNKNOWN.

**Licencia y redistribución:** REVIEW_REQUIRED. No explicit license for security-advisory content or blanket reuse permission verified on the Parrot pages reviewed. Do not assume software/open-source licenses cover advisory text, images, or other content. Conservative handling: metadata-only internal reference pending rights review; no republication of full text absent permission or confirmed license. Commercial reuse, bulk redistribution, mirroring, public republication, and attribution requirements for Parrot advisory content: REVIEW_REQUIRED / UNKNOWN. Preserve source URL and publisher attribution for factual metadata; obtain legal review/permission before republishing protected text or downloading/bulk redistributing documents. Third-party Tenable material has separate publisher rights and terms; do not treat it as Parrot content.

**Valor y limitaciones:** Potential value: manufacturer technical security context for ANAFI Ai plus scattered independent vulnerability records with affected firmware/CVEs. Not a verified Parrot security-advisory service/catalog; scope mixes product cybersecurity documentation, audit announcements, bug bounty information, and third-party research. Keep components distinguished; no inferred feed or scraping.

**Evidencia primaria revisada:**
- <https://www.parrot.com/en/drones/anafi-ai/technical-documentation/cybersecurity>
- <https://www.parrot.com/en/newsroom/ff6-audit>
- <https://www.tenable.com/security/research/tra-2019-22>
- <https://www.yeswehack.com/news/parrot-launches-its-bug-bounty-in-partnership-with-yeswehack>

### 86. Autel Robotics Data Security page (public advisory feed unverified)

**Editor/publicador:** Autel Robotics (entidad editorial exacta para avisos: UNKNOWN). **Dominio:** autelrobotics.com. **Prioridad propuesta por la ficha:** low — la fuente no se verificó como catálogo/feed de advisories; revaluar si Autel publica un directorio o confirma canal/feed oficial.. **Confianza:** media para página oficial y restricciones generales de contenido; baja para caracterización de advisories porque no se encontró un catálogo verificable. Revisión 2026-11-14.

**URL canónica:** <https://www.autelrobotics.com/data-security/>. **Documentación:** <https://www.autelrobotics.com/data-security/>.

**Endpoints verificados:**
- <https://www.autelrobotics.com/data-security/> — página oficial de seguridad de datos; texto visible finaliza con encabezados ‘Vulnerability Submission Process’ y ‘Latest Announcements’ en una captura, pero no evidencia avisos descargables ni endpoint de advisories. En otra extracción fresca los encabezados no aparecen; consistencia/contenido dinámico UNKNOWN.

**Formatos y acceso:**
- HTML público en la página indicada; respuesta extraída como página web. Formato de advisories y existencia de archivos/API: UNKNOWN.
- No se verificó feed, JSON, RSS, CSV, página paginada ni portal dedicado.

**Descarga completa:** UNKNOWN; no existe enlace oficial verificable a colección/descarga de advisories. No se descargó código ni PoC.

**Sincronización incremental:** UNKNOWN; no se identificó endpoint de deltas, feed, cursor, paginación o mecanismo de sincronización; no inferir scraping/API.

**Cadencia:** UNKNOWN; sin frecuencia documentada en las fuentes oficiales consultadas.

**Historial y revisiones:** UNKNOWN para historial/revisiones de advisories. Página ‘Data Security’ describe prácticas generales y su extracción no mostró publicaciones de avisos ni historial. White paper oficial enlazado como noticia con fecha 2025-10-29 y actualización septiembre 2025, pero no es un advisory.

**Límites, autenticación y paginación:** La página Data Security es accesible públicamente sin autenticación en consulta. Límites de acceso/uso, autenticación para advisories, rate limits y paginación: UNKNOWN; ningún endpoint de advisories verificado.

**Identificadores, productos y versiones:** Página general refiere a app/firmware/logs, aeronave y control remoto; no se verificaron IDs de advisory, CVE, modelos afectados ni versiones corregidas publicados como avisos. UNKNOWN para identificadores y datos específicos de vulnerabilidad.

**Licencia y redistribución:** Conservador: no asumir licencia abierta ni permiso de reutilización del contenido de avisos. Términos generales Autel declaran que el contenido del sitio pertenece a Autel/licenciantes/proveedores y prohíben copiar, reproducir, descargar o distribuir sin permiso previo expreso por escrito, salvo excepción expresamente indicada. Esos términos cubren contenido web en general; si hubiera avisos separados o licencia específica, REVIEW_REQUIRED. Software cliente separado: no es el objeto de esta ficha; licencia de software desconocida y no debe inferirse desde términos del contenido. Redistribución, republicación, uso comercial y publicación de copias: no autorizados por defecto bajo términos generales del sitio sin permiso escrito; REVIEW_REQUIRED para aplicación concreta a un eventual advisory. Atribución solicitada/no especificada: UNKNOWN; atribuir a Autel Robotics y URL fuente no sustituye permiso.

**Valor y limitaciones:** Fuente primaria de Autel para declaraciones generales sobre seguridad/datos y posible canal de vulnerabilidades. No quedó verificada una colección de security advisories de drones, ni contenido de advisories o flujo de publicación; no tratar como feed de vulnerabilidades ni recolectar por scraping sin evidencia/permisión. Alcance de ficha limitado a página oficial Data Security y términos/contenido oficial relacionado; el white paper es componente contextual separado, no advisory.

**Evidencia primaria revisada:**
- <https://www.autelrobotics.com/data-security/>
- <https://www.autelrobotics.com/clause/>
- <https://www.autelrobotics.com/news/white-paper/>

### 87. PX4 Autopilot

**Editor/publicador:** PX4 Project / Dronecode Foundation. **Dominio:** drones and robotics. **Prioridad propuesta por la ficha:** high. **Confianza:** High for official URLs, documented clone workflow, project scope and code/documentation license split; medium for asset scope; UNKNOWN for quotas, pagination policy, retention and bulk docs export.

**URL canónica:** <https://github.com/PX4/PX4-Autopilot>. **Documentación:** <https://docs.px4.io/main/en/>.

**Endpoints verificados:**
- <https://github.com/PX4/PX4-Autopilot> — endpoint revisado; ver limitaciones en la ficha
- <https://github.com/PX4/PX4-Autopilot/releases> — endpoint revisado; ver limitaciones en la ficha
- <https://api.github.com/repos/PX4/PX4-Autopilot/releases> — endpoint revisado; ver limitaciones en la ficha
- <https://docs.px4.io/main/en/> — endpoint revisado; ver limitaciones en la ficha
- <https://docs.px4.io/main/en/contribute/licenses> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Git source; recursive clone documented by PX4 build guide.
- Public GitHub Releases API endpoint returns JSON release and asset metadata; observed assets include board-specific .px4/.bin and SPDX JSON.
- Versioned web documentation; archived guide repository points source to PX4-Autopilot/docs.
- No documentation bulk export endpoint verified: UNKNOWN.

**Descarga completa:** Source can be obtained via documented recursive Git clone. Prebuilt firmware is release- and board-specific. Complete documentation export: UNKNOWN; no scraping inferred.

**Sincronización incremental:** Git history/tags and GitHub release records are available. PX4-specific delta feed or documentation sync API: UNKNOWN.

**Cadencia:** UNKNOWN; no guaranteed schedule verified.

**Historial y revisiones:** Git history, branches and tags; versioned release archive and notes (main and v1.12-v1.18 documented). Release API exposes release IDs/timestamps and stable/prerelease metadata. Retention guarantees: UNKNOWN.

**Límites, autenticación y paginación:** Public access observed for repository, docs and Releases API. Exact API quota, pagination limits and auth policy: UNKNOWN; no source-specific requirements verified.

**Identificadores, productos y versiones:** Repository PX4/PX4-Autopilot; release tags such as v1.17.0 and v1.18.0-rc1; numeric GitHub release/asset IDs. Flight stack supports drones and unmanned vehicles including multirotor, fixed-wing, VTOL and rovers. Build guide says firmware/custom version is derived from Git tag and exposed in MAVLink AUTOPILOT_VERSION.

**Licencia y redistribución:** Distinct licenses: flight stack and middleware BSD 3-Clause; PX4 User Guide documentation CC BY 4.0, per official license page. Treat firmware bundles, SBOMs and third-party/embedded materials as REVIEW_REQUIRED by artifact. Conservative disposition: metadata indexing only pending artifact-level rights review. Preserve applicable notices and provide CC BY 4.0 attribution for covered documentation. Do not assume the code license covers docs, firmware bundles, dependencies, trademarks or logos. Commercial/public redistribution of selected artifacts: REVIEW_REQUIRED until scope and notices are checked.

**Valor y limitaciones:** Primary source for PX4 software, release metadata/notes, firmware assets and engineering documentation. Broad project record only: software, docs, hardware references and release components have distinct formats and rights. No verified generic docs API, delta feed, fixed cadence or complete docs export; no scraping inferred.

**Evidencia primaria revisada:**
- <https://docs.px4.io/main/en/>
- <https://docs.px4.io/main/en/contribute/licenses>
- <https://docs.px4.io/main/en/dev_setup/building_px4>
- <https://docs.px4.io/main/en/releases/index>
- <https://github.com/PX4/PX4-Autopilot>
- <https://github.com/PX4/PX4-Autopilot/releases>
- <https://api.github.com/repos/PX4/PX4-Autopilot/releases>
- <https://github.com/PX4/PX4-user_guide>

### 88. ArduPilot — documentación oficial y firmware builds

**Editor/publicador:** ArduPilot Dev Team / ArduPilot project. **Dominio:** ardupilot.org. **Prioridad propuesta por la ficha:** high. **Confianza:** medium

**URL canónica:** <https://ardupilot.org/>. **Documentación:** <https://ardupilot.org/ardupilot/>.

**Endpoints verificados:**
- <https://ardupilot.org/ %28portal; páginas HTML de documentación por vehículo/producto%29> — endpoint revisado; ver limitaciones en la ficha
- <https://firmware.ardupilot.org/ %28índice navegable de firmware/builds%29> — endpoint revisado; ver limitaciones en la ficha
- <https://firmware.ardupilot.org/Copter/ %28ruta comprobada; remite a la guía de binarios precompilados%29> — endpoint revisado; ver limitaciones en la ficha
- <https://github.com/ArduPilot/ardupilot/releases %28historial de versiones/releases del repositorio%29> — endpoint revisado; ver limitaciones en la ficha
- <https://ardupilot.org/dev/docs/wiki-offline-copies.html %28mecanismo documentado de descarga offline; manifiestos/archivos generados descritos por la documentación%29> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Documentación web HTML legible públicamente; guía explica exportación offline a un archivo HTML portátil con páginas, imágenes e índice de búsqueda.
- Servidor de firmware de navegación web, clasificado por vehículo/producto y tipo stable/beta/latest; formatos de cada binario varían por destino y no se inventaría una lista global; UNKNOWN sin enumerar cada directorio/build.
- La documentación offline especifica archivos .tar.gz, offline-manifest.json, <wiki>-offline.tar.gz y <wiki>-files.json en el contexto de esa función web.
- Acceso sin autenticación observado para las páginas consultadas; credenciales/API keys no documentadas ni requeridas en ellas.
- No se verificó endpoint API genérico ni se presupone que el sitio autorice scraping o extracción automatizada.

**Descarga completa:** Parcialmente verificado: la función oficial Offline Copies permite al usuario guardar un wiki y exportar un único HTML con páginas/imágenes/índice. La guía técnica documenta archivo por wiki y archivo de imágenes compartidas (~440 MB indicados en la página consultada). Esto no demuestra exportación integral de todos los productos/fuentes ArduPilot ni autoriza descarga automatizada. Servidor ofrece archivos navegables, sin evidencia revisada de descarga masiva garantizada.

**Sincronización incremental:** Documentado solo para copias offline en navegador: manifiesto <wiki>-files.json con hash por ruta y descarga diferencial de archivos cambiados; descarga completa inicial con artefactos descritos. No se verificó API pública reutilizable, protocolo estable para clientes externos o sincronización de todo ArduPilot; UNKNOWN para esos casos.

**Cadencia:** UNKNOWN como cadencia regular de actualización de firmware/documentación. La página del repositorio ardupilot_wiki describe actualización del sitio aproximadamente cada 24 horas; la función offline comprueba cambios cuando la página Offline Copies está abierta y habilitada, sin intervalo general de publicación confirmado.

**Historial y revisiones:** GitHub mantiene historial de commits del repositorio de software y página de Releases con versiones/tags publicados; se comprobó listado hasta 4.7.2 fechado 11-oct-2026 para varios vehículos. El repositorio ardupilot_wiki no ofrece releases publicadas según su página; UNKNOWN para una API de revisiones/versionado de cada página documental. Páginas de noticias también registran lanzamientos históricos.

**Límites, autenticación y paginación:** Sin autenticación observada para páginas oficiales revisadas. Límites/rate limits, paginación de endpoints de datos y garantías de descarga completa: UNKNOWN; no se verificó API de datos. Releases de GitHub tiene navegación paginada de interfaz, pero no se prescribe endpoint API. No inferir scraping masivo. Descarga offline requiere conexión y almacenamiento de navegador; guía indica aprox. 440 MB de imágenes comunes más aprox. 75 MB para Copter.

**Identificadores, productos y versiones:** Productos documentados: Copter, Plane, Rover, Sub, Blimp, Antenna Tracker, además de Mission Planner/APM Planner y periféricos/herramientas en el servidor. Builds identificados por vehículo/placa y canal stable, beta o latest; latest se describe como código más reciente y orientado a desarrolladores. Releases usan nombres/versiones como Copter-4.7.2, Plane-4.7.2 y Rover-4.7.2. Identificador persistente para ficha de contenido individual: UNKNOWN.

**Licencia y redistribución:** Separar contenido de software. El código/firmware ArduPilot se declara GPLv3 (en algunas páginas, GPLv3 o posterior); esto no licencia automáticamente la documentación. La guía de edición wiki indica que todo el contenido de la wiki se licencia CC BY-SA 3.0 Unported; aplicar atribución y compartir bajo misma licencia a redistribuciones/adaptaciones de contenido cubierto. Para otros activos (imágenes, marcas, contribuciones/terceros) verificar derechos individualmente: REVIEW_REQUIRED. Licencia conservadora de catálogo: CC BY-SA 3.0 solo para contenido wiki expresamente cubierto, software excluido y bajo su licencia independiente. Para texto/wiki cubierto: redistribuir/adaptar solo respetando CC BY-SA 3.0 (atribución, enlace/licencia e indicar cambios; compartir adaptaciones bajo términos compatibles) y revisar avisos/terceros. Para firmware/software, cumplir GPLv3 y obligaciones aplicables; no confundir con licencia de documentación. Publicación comercial del contenido: REVIEW_REQUIRED hasta verificar licencias de imágenes/activos y alcance de cada página. No se verificaron términos que permitan replicar el sitio entero o usar scraping; no asumirlo.

**Valor y limitaciones:** Fuente primaria útil para manuales operativos/técnicos, productos, descargas binarias oficiales, canales de firmware y releases. Registro acotado a documentación oficial + índice de builds/release; no es catálogo API. La documentación y firmware tienen componentes/licencias/versionado distintos. Full snapshot automatizado, API, formato exhaustivo por build, cuotas, política de scraping y cobertura de licencias de activos individuales no verificados (UNKNOWN/REVIEW_REQUIRED). No ejecutar ni descargar código/PoCs; sin referencias operativas de explotación.

**Evidencia primaria revisada:**
- <https://ardupilot.org/>
- <https://ardupilot.org/ardupilot/>
- <https://ardupilot.org/ardupilot/docs/common-downloads_firmware.html>
- <https://firmware.ardupilot.org/>
- <https://firmware.ardupilot.org/Copter/>
- <https://ardupilot.org/dev/docs/license-gplv3.html>
- <https://ardupilot.org/ardupilot/docs/common-wiki-editing-quick-edit.html>
- <https://ardupilot.org/ardupilot/docs/common-wiki-editing-guide.html>
- <https://ardupilot.org/dev/docs/wiki-offline-copies.html>
- <https://github.com/ArduPilot/ardupilot_wiki>
- <https://github.com/ArduPilot/ardupilot/releases>

### 89. Betaflight (firmware/controladores de vuelo)

**Editor/publicador:** Team Betaflight; firmware source hosted under betaflight organization on GitHub. **Dominio:** betaflight.com; github.com/betaflight. **Prioridad propuesta por la ficha:** medium. **Confianza:** media para funciones descritas y licencia del repositorio firmware; baja/UNKNOWN para API cloud pública, descarga masiva y licencia/reuso del contenido editorial

**URL canónica:** <https://betaflight.com/>. **Documentación:** <https://betaflight.com/docs/wiki>.

**Endpoints verificados:**
- <https://betaflight.com/docs/wiki/app/firmware-flasher-tab> — documentación sobre el proceso UI de cloud build; no documenta URL/contrato HTTP público del servicio
- <https://github.com/betaflight/betaflight> — repositorio de firmware, README y releases
- <https://github.com/betaflight/config> — definiciones de configuración de targets usadas en builds

**Formatos y acceso:**
- Wiki HTML pública y documentación de instalación/uso
- Firmware fuente versionado en Git; releases en GitHub; archivos binarios generados por el proceso online de Betaflight App/cloud build
- El repositorio config contiene config.h/config.c/config.mk y definiciones por target; no se verificó feed/API de extracción pública estructurada
- Acceso web público; autenticación requerida para operaciones GitHub que la plataforma restrinja (UNKNOWN en cada endpoint concreto)
- No se verificó exportación completa oficial en un único paquete de datos/documentación

**Descarga completa:** Parcial por componente: firmware fuente puede obtenerse mediante GitHub (clonar/descargar repo o releases); la documentación describe cargar/descargar una imagen firmware concreta generada online para target/versión/opciones. UNKNOWN si existe una descarga masiva oficial de todo el wiki, builds o targets; no asumirla.

**Sincronización incremental:** No se documenta API/delta/paginación para contenido o builds. Repos Git ofrecen historial/commits como capacidad de GitHub, pero no equivalen a un sync API documentado; no implementar scraping ni inferir endpoints.

**Cadencia:** Release notes 2025.12 dicen que versiones siguen YYYY.M.PATCH y esperan releases cada 6 meses; es expectativa, no SLA. Wiki declara que contenido puede añadirse/actualizarse con frecuencia. Verificado 2026-11-14.

**Historial y revisiones:** Firmware: historial de commits, branches, tags/releases y pull requests en GitHub; el flasher permite elegir release/desarrollo, algunos commits recientes, PR por #ID o SHA. Targets: metadata DATE y VERSION restringen disponibilidad por release. Wiki: UNKNOWN si hay historial/revisión pública completa y descargable.

**Límites, autenticación y paginación:** No hay límites, cuota, política de rate limit, autenticación API o paginación documentados para endpoint de cloud build en la documentación consultada; URL/API pública exacta UNKNOWN. UI requiere Betaflight App, conexión al controlador para flashear; descarga online compone target, versión y opciones. Releases RC/desarrollo requieren habilitar opciones expertas. No inferir una API.

**Identificadores, productos y versiones:** Firmware usa versiones (convención reciente YYYY.M.PATCH; releases previas también documentadas), etiquetas Git y SHA; targets se identifican por BOARD_NAME único y MANUFACTURER_ID, con MCU/metadata config; repo config describe REFERENCE SHA256, DATE y VERSION para soporte/compatibilidad. El producto aquí es software para FC, no fabricante de controladores; Betaflight dice que no fabrica/vende hardware.

**Licencia y redistribución:** El firmware del repositorio betaflight/betaflight declara GPL-3.0; esa licencia aplica al software cubierto, no debe extenderse automáticamente al texto, imágenes o wiki. La wiki muestra copyright © 2026 Team Betaflight y no encontré licencia abierta explícita del contenido: UNKNOWN; tratar contenido documental como todos los derechos reservados y REVIEW_REQUIRED antes de copiar/republicar. Licencia de cada binario/config/contribución debe verificarse en su componente. Para firmware bajo GPLv3, redistribución y uso comercial están permitidos sujetos a condiciones GPL (avisos/licencia, cambios identificados y obligaciones de fuente/corresponding source al distribuir obras cubiertas). No se verificó permiso para republicar contenido editorial, imágenes, logos o material de terceros de la wiki; no republicar salvo autorización/licencia confirmada. Atribuir Team Betaflight y enlazar fuente al citar breves referencias, sujeto a revisión legal; atribución no sustituye permiso.

**Valor y limitaciones:** Fuente primaria valiosa para versiones de firmware, compatibilidad/configuración de targets, guías de flasheo y notas de release. Ficha acotada: wiki/documentación + repositorio firmware/config, no catálogo de fabricantes o controladores como productos físicos. Sin endpoint de datos público confirmado ni garantía de dumps completos; documentación nueva es work in progress. No ejecutar ni descargar código/PoCs; no se consultan PoCs.

**Evidencia primaria revisada:**
- <https://betaflight.com/docs/wiki/app/firmware-flasher-tab>
- <https://betaflight.com/docs/wiki/getting-started/firmware-installation>
- <https://betaflight.com/docs/wiki/release/Betaflight-2025-12-Release-Notes>
- <https://betaflight.com/docs/wiki>
- <https://github.com/betaflight/betaflight>
- <https://github.com/betaflight/betaflight/blob/master/LICENSE>
- <https://github.com/betaflight/betaflight/releases>
- <https://github.com/betaflight/config>

### 90. INAV flight-controller firmware and official project documentation

**Editor/publicador:** INAV project / iNavFlight contributors. **Dominio:** inavflight.github.io / github.com/iNavFlight. **Prioridad propuesta por la ficha:** Medium — valuable primary technical/version source, but chiefly software/documentation rather than a structured reference dataset.. **Confianza:** Medium for official identity, release/docs locations, cadence statement, and firmware repository GPLv3 text; Low/UNKNOWN for complete download, endpoint semantics, pagination/limits, and documentation/content reuse rights. Reviewed 2026-11-14 as requested.

**URL canónica:** <https://github.com/iNavFlight/inav>. **Documentación:** <https://inavflight.github.io/>.

**Endpoints verificados:**
- <https://github.com/iNavFlight/inav/releases> — public GitHub release listing; firmware release page is linked from the official repository README. No separate stable machine-readable API endpoint is asserted.
- <https://github.com/iNavFlight/inav/wiki> — official wiki/documentation index

**Formatos y acceso:**
- Public web documentation in HTML/Markdown on GitHub Pages/GitHub Wiki.
- Firmware is linked from official release materials and is flashed with INAV Configurator; exact asset filenames/formats vary by release/target and are UNKNOWN here.
- Firmware source repository is publicly viewable on GitHub; no authentication requirement for public pages was observed.

**Descarga completa:** UNKNOWN as a complete bulk-download mechanism for all firmware targets/releases. The official release page exposes individual release assets; README directs users to download firmware and flash using Configurator. No verified archive/catalog covering every target was established.

**Sincronización incremental:** UNKNOWN. Releases and changelogs exist, but no documented delta feed, cursor, or incremental-sync protocol was verified. Do not infer an API or scrape undocumented endpoints.

**Cadencia:** Official docs state large releases annually and smaller/support/maintenance releases as needed or throughout the year; not a fixed schedule. Evidence: https://inavflight.github.io/ and https://github.com/iNavFlight/inav/wiki

**Historial y revisiones:** GitHub Releases and changelog/release notes provide versioned history; official wiki lists historical notes through older versions. Version scheme is SemVer since INAV 4.0; matching firmware and Configurator major versions is required/recommended. Evidence: https://github.com/iNavFlight/inav/releases and https://github.com/iNavFlight/inav/wiki

**Límites, autenticación y paginación:** Public GitHub access; authenticated access was not indicated for the reviewed pages. GitHub release listing may paginate as a website, but page size, API pagination/rate limits, asset retention limits, and any full-history guarantees are UNKNOWN. No API use is proposed.

**Identificadores, productos y versiones:** Project/repository identifier iNavFlight/inav; products are INAV flight-controller firmware and a separate INAV Configurator client (iNavFlight/inav-configurator). Firmware supports multiple flight-controller targets; exact target identifiers are release-specific. Releases use major.minor.patch SemVer since 4.0, with corresponding major versions for firmware and Configurator. Evidence: https://github.com/iNavFlight/inav/wiki and https://github.com/iNavFlight/inav-configurator

**Licencia y redistribución:** Firmware repository LICENSE contains GNU GPL version 3 text; verify per-file notices and release component provenance before reuse. That software license does not establish a license for wiki/docs, release prose, artwork, maps, or other content. Content license/permissions are UNKNOWN; conservative ingestion/republication disposition: REVIEW_REQUIRED, no republication absent confirmation. For covered GPLv3 software, redistribution (including commercial distribution) is permitted subject to GPLv3 conditions, including notices/license and corresponding-source obligations where applicable; confirm exact covered components and binary obligations with counsel. Commercial/public redistribution of documentation, images, release prose, or bundled third-party material: REVIEW_REQUIRED because a content license was not verified. Attribute INAV/iNavFlight and preserve copyright/license notices for software where required; required content attribution terms are UNKNOWN.

**Valor y limitaciones:** Primary source for INAV firmware releases, target support, release notes, installation/configuration documentation, and version history. This is a multi-component project: firmware, Configurator, docs/wiki, and possible third-party assets have distinct licensing/provenance. This record covers official firmware/release/docs links only; it does not assert a firmware API, complete data dump, stable asset schema, or scraping permission.

**Evidencia primaria revisada:**
- <https://github.com/iNavFlight/inav>
- <https://github.com/iNavFlight/inav/releases>
- <https://github.com/iNavFlight/inav/wiki>
- <https://github.com/iNavFlight/inav/blob/master/LICENSE>
- <https://github.com/iNavFlight/inav-configurator>
- <https://inavflight.github.io/>

### 91. ROS / ROS 2 Security Advisories (official disclosure scope)

**Editor/publicador:** Open Robotics / ROS 2 Security Working Group; avisos concretos pueden ser gestionados por distintos repositorios mantenedores. **Dominio:** Robótica; vulnerabilidades de software ROS 2. **Prioridad propuesta por la ficha:** media — relevante para inventario de seguridad robótica, pero el feed completo y las condiciones de reutilización de avisos no están verificados.. **Confianza:** Alta sobre contenido del REP y URLs oficiales; baja sobre disponibilidad, completitud, formato y licencia de advisories individuales.

**URL canónica:** <https://github.com/ros2/sros2/security>. **Documentación:** <https://ros.org/reps/rep-2006.html>.

**Endpoints verificados:**
- <https://ros.org/reps/rep-2006.html> — REP-2006, política activa y alcance ROS 2 Common Packages según REP-2005.
- <https://ros.org/reps/rep-2005.html> — índice de ROS 2 Common Packages; la composición varía por distribución.
- <https://github.com/ros2/sros2/security> — página de seguridad de repositorio, reproduce la política oficial.
- <https://github.com/ros2/ros2/security/advisories> — página de avisos del repositorio; interfaz visible, no se verificó un inventario descargable.
- <mailto:security@openrobotics.org> — canal de recepción privada de informes; no es feed de advisories.

**Formatos y acceso:**
- REP-2006: documento web en texto/RST; metadatos indican Content-Type text/x-rst.
- Página GitHub Security Advisories: HTML/interfaz web; formato de exportación/API pública específica UNKNOWN.
- Política instruye enviar vulnerabilidades por correo electrónico privado; no publica endpoint de ingestión automatizada.

**Descarga completa:** UNKNOWN para descarga integral de avisos: no se documenta archivo/feed de advisories ni descarga completa. La política REP se lee públicamente en https://ros.org/reps/rep-2006.html; esto no equivale a un corpus de avisos.

**Sincronización incremental:** UNKNOWN; no se documenta feed, cursor, delta, webhook ni mecanismo de sincronización de avisos ROS 2. No inferir API ni scraping de la página GitHub.

**Cadencia:** UNKNOWN para publicaciones de advisories. REP-2006 dice que la respuesta al reporte normalmente ocurre dentro de dos días laborables y que la divulgación coordinada normalmente espera a una corrección o al menos 90 días desde el reporte; no establece cadencia de publicación periódica.

**Historial y revisiones:** REP-2006 informa Created: 12-May-2020, Status: Active, Post-History vacío en la representación consultada. Historial completo de cambios de política: UNKNOWN. Historial/revisiones del conjunto de avisos: UNKNOWN.

**Límites, autenticación y paginación:** REP pública sin autenticación observada; ningún límite/paginación documentado. Los reportes se envían a una lista privada security@openrobotics.org y pueden requerir intercambio de claves PGP. GitHub muestra interfaz de advisories, pero auth, límites, paginación y accesibilidad de registros concretos: UNKNOWN; no asumir acceso completo ni API.

**Identificadores, productos y versiones:** REP-2006 dice que, cuando corresponda, se coordinará/asignará un identificador de vulnerabilidad con estándar de la industria; tipo y campo no garantizados. Alcance de política: código de ROS 2 Common Packages según REP-2005, lista cambiante por distro. Lista de distribuciones con actualizaciones de seguridad enlazada por política: https://docs.ros.org/en/rolling/Releases.html. Identificadores de advisories, productos/versiones afectadas y esquema de datos: UNKNOWN hasta verificar cada aviso individual.

**Licencia y redistribución:** Conservador: licencia del contenido de REP-2006 expresamente indicada como dominio público o CC0-1.0-Universal, lo que sea más permisivo. Esto cubre esa política, no necesariamente avisos, contenido de repositorios, marcas, datos de terceros ni software. Licencias del contenido de advisories: REVIEW_REQUIRED. No heredar licencias de software cliente al contenido. REP-2006 permite reutilización de su texto bajo CC0/dominio público, con atribución recomendada a ROS 2 Security Working Group/Open Robotics y enlace/fuente; atribución no declarada obligatoria en el REP. Para avisos: términos de reutilización, redistribución, uso comercial y publicación no verificados: REVIEW_REQUIRED. No republicar advisory completo ni datos de terceros hasta verificar términos por aviso; metadatos mínimos con URL y atribución sujeto a revisión legal.

**Valor y limitaciones:** Fuente primaria para alcance y política de divulgación ROS 2; el REP fija alcance en paquetes comunes, canal privado y prácticas de coordinación, pero no constituye un catálogo público completo de vulnerabilidades. Grupo amplio limitado aquí a política y superficies oficiales de avisos; no incluye CVE/NVD, Robot Vulnerability Database ni avisos de proveedores terceros. No ejecutar ni descargar PoCs; referencias a explotación solo como metadatos.

**Evidencia primaria revisada:**
- <https://ros.org/reps/rep-2006.html>
- <https://ros.org/reps/rep-2005.html>
- <https://github.com/ros2/sros2/security>
- <https://github.com/ros2/ros2/security/advisories>
- <https://docs.ros.org/en/rolling/Releases.html>

### 92. Qualcomm Product Security Advisories / Security Bulletins (chipsets)

**Editor/publicador:** Qualcomm Technologies, Inc. (QTI). **Dominio:** docs.qualcomm.com; qualcomm.com. **Prioridad propuesta por la ficha:** high. **Confianza:** media-alta para contenido y términos generales; baja/UNKNOWN para mecanismos de sincronización, límites técnicos y cobertura completa del archivo. Revisado 2026-11-14.

**URL canónica:** <https://www.qualcomm.com/company/product-security>. **Documentación:** <https://docs.qualcomm.com/product/publicresources/securitybulletin>.

**Endpoints verificados:**
- <https://docs.qualcomm.com/product/publicresources/securitybulletin %28oficial; índice dinámico, contenido de lista no extraíble en consulta textual%29> — endpoint revisado; ver limitaciones en la ficha
- <https://docs.qualcomm.com/securitybulletin/may-2026-bulletin.html %28boletín individual HTML verificado%29> — endpoint revisado; ver limitaciones en la ficha
- <https://qualcomm.com/company/product-security/bulletins/november-2019-bulletin %28URL histórica oficial verificada%29> — endpoint revisado; ver limitaciones en la ficha
- <No se verificó endpoint API, feed, exportación masiva ni URL estable para descarga completa; no inferirlos.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- HTML legible públicamente mediante navegador/web; página individual de boletín.
- No se verificaron formatos JSON/XML/CSV, archivos adjuntos descargables, autenticación requerida ni documentación de API.
- Índice actual puede renderizarse dinámicamente: extracción de texto no mostró la lista, aunque la página es accesible.

**Descarga completa:** UNKNOWN. Se verificaron páginas individuales accesibles, pero no una descarga/archivo completo de todos los avisos ni un procedimiento oficial de exportación masiva.

**Sincronización incremental:** UNKNOWN. No se documentan delta tokens, marcas de agua, feed, API ni mecanismo incremental. No inferir scraping del índice.

**Cadencia:** El boletín de noviembre de 2019 declara explícitamente un único boletín mensual que combina vulnerabilidades de código abierto y cerrado desde septiembre de 2019. La cadencia mensual se documenta ahí; vigencia/cumplimiento actual UNKNOWN.

**Historial y revisiones:** El aviso de noviembre de 2019 indica Version 1.0 y fecha Published 11/04/2019. Boletín de mayo de 2026: Published 05/04/2026. No se verificó historial de revisiones posteriores ni política de retención/archivo completa.

**Límites, autenticación y paginación:** Límites de tasa, paginación, cuotas, autenticación y condiciones automatizadas: UNKNOWN. Algunas páginas públicas se leen sin login en la consulta. No se documenta interfaz para recorrer o descargar en lote.

**Identificadores, productos y versiones:** Boletines incluyen identificadores CVE/Public ID, clasificación de severidad, tecnología/área, CVSS (en boletines recientes), fechas de reporte/notificación y listas de chipsets afectados. Ejemplo mayo 2026: CVE-2026-25262 lista MDM9x07, MDM9x45, MDM9x55, MDM9x65, MSM8909, MSM8916, MSM8952 y SDX50. No necesariamente incluyen versiones de firmware/software afectadas o corregidas; versionado aplicable por producto UNKNOWN.

**Licencia y redistribución:** Conservador: no asumir licencia abierta para el contenido de los boletines. Los términos generales de Qualcomm permiten descarga para uso personal/no comercial salvo acuerdo/licencia distinta, restringen reproducir, distribuir, publicar o usar comercialmente sin permiso escrito/licencia expresa. El permiso de uso del software citado o enlazado no concede derechos sobre el texto/tablas del boletín. No redistribuir ni republicar boletines, tablas o extractos sustanciales; no uso comercial/publicación de contenido descargado sin autorización/licencia expresa. Mantener avisos de propiedad si el uso permitido autoriza copias. Atribución: citar Qualcomm Technologies, Inc., título/fecha y URL canónica; atribución por sí sola no sustituye permiso. En caso de publicación/comercialización, REVIEW_REQUIRED con asesoría/licencia escrita.

**Valor y limitaciones:** Fuente primaria útil para vulnerabilidades Qualcomm y correspondencia CVE-chipset/tecnología/severidad; boletines describen issues remediados y a veces enlazan código disponible públicamente. Grupo amplio: este registro cubre boletines de seguridad relativos a productos/chipsets; excluye trackers de terceros y código fuente. Los avisos son para clientes/OEM y no siempre identifican versiones afectadas/corregidas ni estado de parches del dispositivo. No acceder/descargar código o PoC; explotación solo metadata.

**Evidencia primaria revisada:**
- <https://docs.qualcomm.com/product/publicresources/securitybulletin>
- <https://docs.qualcomm.com/securitybulletin/may-2026-bulletin.html>
- <https://qualcomm.com/company/product-security/bulletins/november-2019-bulletin>
- <https://www.qualcomm.com/site/terms-of-use>
- <https://www.qualcomm.com/company/product-security>

### 93. MediaTek Product Security Bulletins (chipsets)

**Editor/publicador:** MediaTek Inc.. **Dominio:** security-vulnerabilities. **Prioridad propuesta por la ficha:** high. **Confianza:** medium (official HTML/policy/terms verified; archive, machine access, cadence, completeness, and separate content license remain unknown)

**URL canónica:** <https://www.mediatek.com/product-security-bulletin>. **Documentación:** <https://www.mediatek.com/product-security-bulletin>.

**Endpoints verificados:**
- <https://www.mediatek.com/product-security-bulletin %28official bulletin landing page; accessible HTML, no bulletin listing visible in extracted static page%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.mediatek.com/product-security-bulletin/march-2026 %28official dated bulletin page; accessible HTML with full extracted content%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.mediatek.com/vulnerability-disclosure-policy %28official reporting/disclosure policy%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.mediatek.com/terms-of-use %28official website terms%29> — endpoint revisado; ver limitaciones en la ficha
- <Exact backend/API, feed, JSON/XML/CSV, downloadable file, or archive endpoints: UNKNOWN; none verified; do not infer or scrape.> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Public HTTPS web pages, HTML content; no login observed for sampled bulletin.
- Bulletin page fields include CVE, subcomponent, severity, CWE, description, affected chipsets and report source.
- No official machine-readable format or public API verified.

**Descarga completa:** The March 2026 bulletin content was accessible in full through the official HTML page and extracted without truncation. No standalone download/export endpoint verified. Completeness is as published on that page; MediaTek says affected chipset lists may be incomplete.

**Sincronización incremental:** UNKNOWN. No documented API, feed, delta mechanism, pagination, or change endpoint verified. Do not infer API or scraping behavior; manual review of official dated pages only is a research proposal, not verified sync support.

**Cadencia:** UNKNOWN as a guaranteed schedule. Official dated pages sampled show bulletins at selected monthly dates; March 2026 page published 2026-03-02. This is not evidence of a contractual monthly cadence.

**Historial y revisiones:** Dated bulletin pages constitute discoverable dated releases, but no consolidated archive/revision API verified. March 2026 page states Version 1.0, date March 2, 2026, description 'Bulletin published'; no subsequent revision history seen. Historical coverage/completeness UNKNOWN.

**Límites, autenticación y paginación:** Sampled pages publicly accessible without authentication. No documented pagination, rate limits, quotas, or programmatic access terms found. Data may be incomplete by publisher's note; OEMs are directed to contact their MediaTek contact for more information.

**Identificadores, productos y versiones:** CVE identifiers; CVSS v3.1 severity; CWE IDs; subcomponent labels; affected MediaTek chipset model identifiers (e.g., MT7902); report source Internal/External. Bulletin publication date/version. No affected firmware/software version or fixed-build field verified in sampled bulletin.

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED for any reuse beyond private/internal review. Website Terms of Use say content is copyright-protected and intended for personal, non-commercial internal use unless specified otherwise; duplication, publication, distribution, transmission, derivative works, or sale are prohibited without prior written permission. No separate content license for security bulletin data verified. Software/client licensing is not applicable/UNKNOWN; do not treat content as open data. No attribution grant or redistribution/commercial/publication permission verified. Obtain prior written MediaTek permission before republication, redistribution, derivative use, or commercial use; attribution alone does not override Terms. Keep CVE/exploitation references to metadata only; do not fetch or execute PoCs/code.

**Valor y limitaciones:** Useful primary-source chipset vulnerability metadata and CVE-to-chipset mapping. One source record covers a broad, changing bulletin family; separate components/archive not verified. Bulletin says OEMs were notified and patches provided at least two months before publication (March 2026 page), and says chipset list may not be complete. No exploit code should be collected.

**Evidencia primaria revisada:**
- <https://www.mediatek.com/product-security-bulletin>
- <https://www.mediatek.com/product-security-bulletin/march-2026>
- <https://www.mediatek.com/vulnerability-disclosure-policy>
- <https://www.mediatek.com/terms-of-use>

### 94. NXP Product Security Vulnerability / PSIRT (advisory documentation; semiconductor products/chipsets)

**Editor/publicador:** NXP Semiconductors B.V. (NXP PSIRT). **Dominio:** hardware_vendor_psirt_advisories. **Prioridad propuesta por la ficha:** high. **Confianza:** medium: políticas PSIRT y términos generales verificados directamente; cobertura/endpoint de advisory individual corroborados, pero no catálogo ni cadencia completos.

**URL canónica:** <https://www.nxp.com/support/support/product-security-vulnerability:PSIRT>. **Documentación:** <https://www.nxp.com/support/support/product-security-vulnerability:PSIRT>.

**Endpoints verificados:**
- <https://www.nxp.com/support/support/product-security-vulnerability:PSIRT> — página PSIRT oficial; muestra proceso, disclosure y acceso a información segura (no un catálogo abierto de advisories).
- <https://www.nxp.com/webapp/sps/download/license.jsp?colCode=NXP_SECUIRTY_ADVISORY_ANSSI_VULNERABILITY&appType=file1&DOWNLOAD_ID=null> — endpoint de licencia/descarga de un advisory citado por NXP; requiere aceptar términos de confidencialidad. El identificador de colección contiene el literal SECUIRTY (así publicado en URL).
- <https://www.nxp.com/docs/en/release-note/RN00104.pdf> — release note oficial enlaza Engineering Bulletin ‘NXP Security Advisory – Bluetooth Vulnerability – ANSSI’; no se verificó un índice completo.

**Formatos y acceso:**
- Página HTML pública de PSIRT; acceso público no implica acceso al contenido de advisories sensibles.
- PDF/documentación descargable a través de endpoints documentales; un caso verificado de advisory presenta acuerdo de confidencialidad antes del acceso.
- Formatos de un catálogo de advisories y export/API: UNKNOWN; no inferir API ni scraping.

**Descarga completa:** UNKNOWN como colección. Se verificó un endpoint de acceso a documentación individual con condiciones de confidencialidad; no se confirmó que el archivo señalado sea descargable íntegramente sin autenticación/aceptación ni su contenido final.

**Sincronización incremental:** UNKNOWN. No se documentaron feed, API, delta, sitemap de advisories ni mecanismo de sincronización incremental; no inferir scraping.

**Cadencia:** UNKNOWN para publicaciones de advisories. NXP documenta que el tiempo de respuesta varía por alcance y que normalmente comunica directamente a clientes afectados; esto no establece una cadencia de publicación.

**Historial y revisiones:** UNKNOWN: no se verificó archivo exhaustivo, política de retención, historial de revisiones ni esquema de versión de advisories. RN00104 (release note, publicado 2025-07-02 según índice oficial) contiene una referencia a un advisory, no acredita historial completo.

**Límites, autenticación y paginación:** PSIRT indica que información segura requiere inicio de sesión/solicitud individual de derechos de acceso y que la solicitud se revisa; los materiales sensibles pueden limitarse o divulgarse con mayor plazo. El endpoint de ejemplo exige acuerdo de confidencialidad y limita divulgación a empleados/contratistas con necesidad de conocer. Paginación/límites técnicos: UNKNOWN; no se verificó catálogo navegable.

**Identificadores, productos y versiones:** PSIRT pide reportar productos y versiones afectados; advisories podrían tratar hardware/software de NXP. No se verificó un esquema público común de identificadores CVE, código de advisory, producto, versión afectada/corregida o fecha/revisión para la colección: UNKNOWN. No extraer ni ejecutar PoCs; referencias de explotación solo como metadata si se autorizara otra fuente.

**Licencia y redistribución:** Conservadora: REVIEW_REQUIRED para todo contenido de advisory y cualquier ingestión/redistribución. Términos generales NXP reservan copyright; permiten reproducir/distribuir contenido no modificado solo para uso personal no comercial y prohíben otros usos sin consentimiento previo escrito. Separadamente, el endpoint de advisory consultado declara que la documentación es confidencial y propietaria; usar solo para apoyar uso legítimo de productos NXP y divulgar únicamente a personal/contratistas obligados a protegerla. El software descargable está sujeto a su licencia propia; no atribuir esa licencia al contenido documental. No republicar, redistribuir, modificar ni usar comercialmente advisories sin autorización escrita/licencia aplicable. El acuerdo individual exige confidencialidad y divulgación restringida. Retener avisos de copyright en reproducciones autorizadas. Citar/linkar fuente oficial y atribuir NXP cuando se permita; atribución por sí sola no concede permiso.

**Valor y limitaciones:** Fuente primaria de NXP sobre vulnerabilidades en productos, impacto, severidad y mitigación, con importancia alta para chipsets/productos embebidos. La página pública describe PSIRT y su proceso pero también señala comunicaciones usualmente directas a clientes y derechos de acceso a información segura; una muestra de advisory está tras términos de confidencialidad. No es un corpus público completo verificable; no asumir disponibilidad, cobertura, frecuencia, API, formato uniforme ni permiso de redistribución.

**Evidencia primaria revisada:**
- <https://www.nxp.com/support/support/product-security-vulnerability:PSIRT>
- <https://www.nxp.com/pages/terms-of-use:TERMSOFUSE>
- <https://www.nxp.com/webapp/sps/download/license.jsp?colCode=NXP_SECUIRTY_ADVISORY_ANSSI_VULNERABILITY&appType=file1&DOWNLOAD_ID=null>
- <https://www.nxp.com/docs/en/release-note/RN00104.pdf>

### 95. Broadcom Product Security / Security Advisories (chipsets scope unverified)

**Editor/publicador:** Broadcom Inc.. **Dominio:** broadcom.com. **Prioridad propuesta por la ficha:** low (until chipset coverage and legal access are verified). **Confianza:** High for cited official page behavior and restrictive terms; low for chipset scope, because no explicit chipset advisory endpoint/dataset was confirmed.

**URL canónica:** <https://support.broadcom.com/web/ecx/security-advisory>. **Documentación:** <https://www.broadcom.com/support/resources/product-security-center>.

**Endpoints verificados:**
- <https://support.broadcom.com/web/ecx/security-advisory> — portal landing/list route; fetch returned access/portal gating text, not a downloadable corpus
- <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/22209> — verified individual Mainframe advisory page
- <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39445> — verified individual VMware advisory page; demonstrates revision log

**Formatos y acceso:**
- Individual advisories rendered as HTML/text on Broadcom Support Portal; machine-readable export/API/RSS/JSON/XML/CSV UNKNOWN.
- Broadcom Product Security Center provides PSIRT email and downloadable PGP public key for vulnerability submissions, not a public advisory dataset.
- Portal list availability may depend on product/account entitlement; open fetch of list yielded portal/access-block message. Exact unauthenticated/authenticated access behavior UNKNOWN.

**Descarga completa:** UNKNOWN. No official bulk archive, complete corpus download or documented export verified. Do not infer crawling/API access from page routes.

**Sincronización incremental:** UNKNOWN. No documented feed, API, delta token, modified-since parameter, or pagination contract verified. Individual advisory page has numeric content ID in URL, but that does not establish a discoverable sequence or delta mechanism.

**Cadencia:** No chipset-specific publication cadence verified. A Mainframe advisory says customers may subscribe to Proactive Notifications; cadence/schedule is not specified. VMware policy is separate and does not establish chipset cadence.

**Historial y revisiones:** Individual VMware example includes numbered revision and dated change log (VMSA-2026-0008, .1); Mainframe sample provides date/status but no revision log. Chipset advisory history/revision practice UNKNOWN.

**Límites, autenticación y paginación:** Portal landing was gated/returned access-denied/portal content on fetch; full login and entitlement requirements for each advisory UNKNOWN. List count/pagination/filters/limits UNKNOWN. One Mainframe notice states customer portal and notifications; no chipset-specific access statement verified.

**Identificadores, productos y versiones:** Observed Broadcom portal examples use numeric notification/content IDs, advisory title, CVE, severity/CVSS, product/component/platform and affected/fixed versions. VMware example uses VMSA-YYYY-NNNN[.revision]. Mainframe example uses CVE and product/version. Chipset-specific identifier conventions and exact product/version coverage UNKNOWN.

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED before ingestion beyond minimal factual metadata or redistribution. Broadcom Terms of Use allow viewing/downloading materials only for personal, non-commercial use with notices retained and prohibit modification, reproduction, public display/distribution, and public/commercial use absent separate permission. A Mainframe advisory expressly labels security matter confidential and internal-use-only, with third-party disclosure barred absent prior written consent. These terms apply to CONTENT; no software-client license is implied. Obtain legal review/permission for any republication or commercial use. Do not republish advisory text, tables, CVSS details or full records without Broadcom's prior written consent/clear applicable license. Keep harvested records private and internal pending legal review; attribute Broadcom and preserve notices if authorized. Terms of Use prohibit public/commercial use and redistribution; sample Mainframe advisory imposes stricter confidentiality. Minimal factual metadata treatment still REVIEW_REQUIRED.

**Valor y limitaciones:** Potentially valuable primary-source security notices with CVE/severity, product, component, version, remediation and sometimes revision history. This record is limited to a Broadcom chipset-scope investigation: reviewed official pages establish Broadcom PSIRT and a portal with component-specific advisories, but do not verify any semiconductor/chipset advisory collection. Do not conflate Symantec Security Center, VMware VMSAs, Mainframe notices or Brocade notices with semiconductor chipset coverage; no chipset endpoint, feed, corpus, or terms exception was confirmed.

**Evidencia primaria revisada:**
- <https://support.broadcom.com/web/ecx/security-advisory>
- <https://www.broadcom.com/support/resources/product-security-center>
- <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/22209>
- <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39445>
- <https://www.broadcom.com/company/legal/terms-of-use>
- <https://www.broadcom.com/support/security-center>
- <https://www.broadcom.com/support/vmware-services/security-response>

### 96. Espressif Security Advisories (chipsets; advisory catalogue/documentation)

**Editor/publicador:** Espressif Systems. **Dominio:** espressif.com. **Prioridad propuesta por la ficha:** high. **Confianza:** medium (primary sources directly checked; corpus transport and reuse permissions beyond posted terms remain unresolved)

**URL canónica:** <https://www.espressif.com/en/support/documents/advisories>. **Documentación:** <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/vulnerabilities.html>.

**Endpoints verificados:**
- <https://www.espressif.com/en/support/documents/advisories %28official advisory landing/list page; exact dynamic document-record/download endpoint not verified%29> — endpoint revisado; ver limitaciones en la ficha
- <https://documentation.espressif.com/AR2026-006_Security_Advisory_Concerning_ECDSA_Secure_Boot_Issue_in_ESP32-H2_ESP32-C5_ESP32-C61_ESP32-P4_ESP32-S31_EN.html> — endpoint revisado; ver limitaciones en la ficha
- <https://documentation.espressif.com/AR2026-006_Security_Advisory_Concerning_ECDSA_Secure_Boot_Issue_in_ESP32-H2_ESP32-C5_ESP32-C61_ESP32-P4_ESP32-S31_EN.pdf> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Public web page/HTML advisory verified; corresponding PDF verified for sampled AR2026-006.
- No stable bulk API, machine-readable feed, or format contract verified. Do not infer or implement scraping/API access.
- Public page/document access; authentication requirement UNKNOWN.

**Descarga completa:** Individual sample advisory is fully readable as HTML and downloadable as PDF via exact URLs above. Complete corpus/bulk download or export: UNKNOWN; landing page did not expose a verifiable full-download mechanism.

**Sincronización incremental:** UNKNOWN. No documented delta, change feed, cursor, or synchronization interface verified.

**Cadencia:** No fixed publication cadence found. Product Security page describes coordinated disclosure of approximately 90 days; that is a vulnerability disclosure workflow target, not a cadence guarantee for published advisories.

**Historial y revisiones:** Sample AR2026-006 exposes Version V1.1 and revision history: V1.0 initial release 2026-06-24; V1.1 added ESP32-S31 on 2026-07-28. ESP-IDF vulnerabilities page says it lists vulnerabilities discovered/fixed per release and warns embargoed/on-going cases may appear after resolution; latest docs recommended. Per-advisory history format beyond sample: UNKNOWN.

**Límites, autenticación y paginación:** Authentication: no login required to read the verified public HTML/PDF sample; catalogue-wide access rules UNKNOWN. Pagination, rate limits, maximum result/page size, and retention: UNKNOWN. Exact stable endpoint parameters not verified.

**Identificadores, productos y versiones:** Official ESP-IDF index includes CVE identifiers and Espressif AR identifiers, with some GitHub GHSA pointers. Entries distinguish ESP-IDF applicability and hardware scope. Sample AR2026-006 identifies ESP32-H2 up to rev v1.2, ESP32-C5 up to v1.2, ESP32-C61 up to v1.1, ESP32-P4 up to v3.2, ESP32-S31 rev v0.0; revision history/version V1.0/V1.1. Coverage mixes chipset/hardware and software/framework advisories; not a chip-only feed.

**Licencia y redistribución:** Conservative: REVIEW_REQUIRED for reuse of advisory content. Espressif Terms of Use reserve intellectual-property rights, prohibit reproducing/distributing website components, and state website content may not be used commercially without prior written consent unless expressly stated otherwise. No separate advisory-content license identified. This is distinct from any software/client license; do not apply ESP-IDF or other software licenses to advisory text/PDFs. Do not republish or commercially redistribute full advisory text/PDFs absent explicit permission. Link to canonical official documents and use minimal factual metadata with attribution pending legal review/permission. Attribution does not itself grant reuse rights. Public availability is not a reuse license.

**Valor y limitaciones:** High-value first-party security impact, affected chip/revision and mitigation information; useful authoritative references include AR, CVE, and GHSA IDs. Limitations: grouped source spans hardware and software/framework issues; no verified bulk endpoint, machine feed, deltas, pagination, cadence, or corpus completeness guarantee. Use official links; metadata-only ingestion is the conservative approach pending permission/legal review.

**Evidencia primaria revisada:**
- <https://www.espressif.com/en/support/documents/advisories>
- <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/vulnerabilities.html>
- <https://documentation.espressif.com/AR2026-006_Security_Advisory_Concerning_ECDSA_Secure_Boot_Issue_in_ESP32-H2_ESP32-C5_ESP32-C61_ESP32-P4_ESP32-S31_EN.html>
- <https://documentation.espressif.com/AR2026-006_Security_Advisory_Concerning_ECDSA_Secure_Boot_Issue_in_ESP32-H2_ESP32-C5_ESP32-C61_ESP32-P4_ESP32-S31_EN.pdf>
- <https://www.espressif.com/en/solutions/product-security>
- <https://www.espressif.com/en/content/terms-use>

### 97. Nordic Semiconductor Security Advisories (silicon/chipset-related scope; public TechDocs collection is broader/unclear)

**Editor/publicador:** Nordic Semiconductor ASA. **Dominio:** docs.nordicsemi.com. **Prioridad propuesta por la ficha:** High for authoritative component security evidence; implementation gated on access and licensing review.. **Confianza:** Medium on publisher, notification channel, advisory metadata description and SDK LTS release behavior; Low/UNKNOWN on data access mechanics, exhaustive chipset coverage, archive completeness, cadence of advisories, revision history and redistribution rights.

**URL canónica:** <https://docs.nordicsemi.com/r/bundle/featured/page/featured/security/security-advisories/security-advisories?contentId=AuDPgpam2cQpwQbqicfJaQ>. **Documentación:** <https://www.nordicsemi.com/Products/Technologies/Security/CRA>.

**Endpoints verificados:**
- <https://docs.nordicsemi.com/r/bundle/featured/page/featured/security/security-advisories/security-advisories?contentId=AuDPgpam2cQpwQbqicfJaQ %28official TechDocs page; extraction yielded only ‘Loading application...’, so individual advisory URLs/endpoints UNKNOWN%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.nordicsemi.com/Products/Technologies/Security/Vulnerability-Disclosure %28official process page; content extraction did not expose policy text%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.nordicsemi.com/Products/Technologies/Security/CRA %28official directions to myNordic security notifications; user account/subscription required per page%29> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Official TechDocs HTML application page is confirmed by Nordic's own LTS blog; machine-readable feed/API format UNKNOWN.
- Nordic says security notifications/advisories delivered through myNordic portal and email to subscribed customers; public unauthenticated complete collection access UNKNOWN.
- Do not infer APIs, scraping, or download endpoints from site behavior.

**Descarga completa:** UNKNOWN. No complete export or bulk-download facility verified. Opening the official advisory collection through text extraction returned only the application loading placeholder; no downloadable complete corpus established.

**Sincronización incremental:** No public feed, delta token, pagination mechanism, or update endpoint verified (UNKNOWN). Nordic states subscriptions in myNordic can notify customers of new relevant issues; subscriptions are notification delivery, not verified data sync API.

**Cadencia:** No fixed advisory publication cadence documented. Official Nordic blog says nRF Connect SDK is normally released quarterly, but LTS patch releases depend on discovered/reported issue severity, are likely periodic once a number of fixes accumulates, and have no predefined calendar. This is SDK cadence, not guaranteed advisory cadence.

**Historial y revisiones:** Advisory list/archive depth, stable revision history, changelog, and record-level revision semantics UNKNOWN. Nordic describes advisories as issue description, affected products, optional public CVE, indicative base score, and remediation/fixed version; no revision guarantees verified.

**Límites, autenticación y paginación:** Nordic directs customers to create a myNordic account and subscribe to product notifications; this indicates account-based access for email/portal notices. Whether every advisory is gated, public collection pagination, rate limits, robots/automation rules, and account eligibility are UNKNOWN. No automated access method assumed.

**Identificadores, productos y versiones:** Nordic says advisories include affected products, CVE when linked to a public CVE, severity/base score, and mitigation or fixed version. Exact schema/mandatory fields UNKNOWN. Broad TechDocs collection scope not established as chipsets-only; Nordic security overview names nRF52840, nRF5340, nRF9160 and nRF54L as hardware families, but do not treat that list as advisory coverage. Nordic LTS blog notes nRF Connect SDK 3.4.0 as first LTS and five-year patch support; SDK advisories may concern software rather than silicon, so separate from chipset advisories unless each record confirms hardware affected.

**Licencia y redistribución:** REVIEW_REQUIRED; conservative default: proprietary copyrighted Nordic documentation/content, no open-content license or general reproduction license verified. Do not confuse software component licenses (e.g. SDK/open-source licenses) with rights to advisory text, metadata, graphics, or PDFs. Nordic's MCP-server terms apply specifically to its MCP Materials and prohibit bulk extraction there; they are not verified as the governing license for TechDocs advisories. Commercial republication, mirroring, repackaging, or bulk redistribution of advisory content: REVIEW_REQUIRED / not authorized by evidence found. Prefer retaining minimal factual identifiers/links and attribution ‘Nordic Semiconductor ASA’; attribution alone is not permission. Public posting/commercial use permissions for this specific advisory collection UNKNOWN; obtain Nordic written permission or legal review before redistributing full text or files.

**Valor y limitaciones:** Primary vendor advisories can describe affected Nordic products, CVE linkage, severity, remediation and fixed versions; useful for authoritative Nordic component risk tracking. Evidence verifies notification process and field descriptions, not a complete public chip-only advisory dataset, machine-readable endpoint, full download, stable history, or permissive content license. Distinguish silicon advisories from SDK/software advisories and verify each record's scope.

**Evidencia primaria revisada:**
- <https://docs.nordicsemi.com/r/bundle/featured/page/featured/security/security-advisories/security-advisories?contentId=AuDPgpam2cQpwQbqicfJaQ>
- <https://www.nordicsemi.com/Products/Technologies/Security/CRA>
- <https://www.nordicsemi.com/Products/Technologies/Security>
- <https://www.nordicsemi.com/Products/Technologies/Security/Vulnerability-Disclosure>
- <https://devzone.nordicsemi.com/nordic/nordic-blog/b/blog/posts/nrf-connect-sdk-gets-long-term-support-with-version-3-4-0>
- <https://docs.nrfcloud.com/docs/platform/cve-scanning>
- <https://www.nordicsemi.com/MCP-Server-Terms-of-Use>

### 98. Exploit-DB reference metadata (Exploit Database index)

**Editor/publicador:** Offensive Security / Exploit Database (repository owner: exploit-database). **Dominio:** exploit-db.com. **Prioridad propuesta por la ficha:** medium. **Confianza:** high for documented Git/CSV fields, access and published SearchSploit cadence; low/REVIEW_REQUIRED for content license, redistribution, API contract and identifier guarantees

**URL canónica:** <https://www.exploit-db.com/>. **Documentación:** <https://www.exploit-db.com/searchsploit>.

**Endpoints verificados:**
- <https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv %28verified direct raw CSV; metadata index%29> — endpoint revisado; ver limitaciones en la ficha
- <https://gitlab.com/exploit-database/exploitdb %28official Git repository; manual documents git clone/update%29> — endpoint revisado; ver limitaciones en la ficha
- <https://www.exploit-db.com/exploits/{EDB-ID} %28individual website record pattern evidenced by live record pages; no bulk API inferred%29> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Public Git repository and directly accessible raw CSV; files_exploits.csv is comma-separated text with header id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url.
- SearchSploit documentation describes files_*.CSV as containing EDB-ID, title, author, publication date, etc.; locally checked-out Git working copy is the documented access pattern.
- No official machine-readable web API endpoint or schema for an API was verified. This record covers exploit index metadata only; do not fetch referenced file paths/PoCs or other repository components.

**Descarga completa:** The full raw files_exploits.csv endpoint responded as a public CSV (document extraction reports ~10.18 MB original length). A full repository checkout is documented using git clone https://gitlab.com/exploit-database/exploitdb.git; it includes exploit files as well as index data, so metadata-only collection should retrieve the CSV alone. No separate metadata-only packaged export verified.

**Sincronización incremental:** No documented delta feed, cursor, since parameter, or pagination for metadata CSV. SearchSploit/Git instructions use updating the local repository (searchsploit -u); an implementation could compare versions/commits or hashes, but that would be a proposed client strategy, not a source-provided delta contract.

**Cadencia:** SearchSploit manual states Git/Homebrew copies can expect daily updates at 05:05 UTC; Kali package weekly. This is documented expectation for client/package updates, not a guaranteed CSV publication SLA.

**Historial y revisiones:** CSV contains date_added and date_updated per row, but not a reliable revision log or row-level change history. Git repository has repository history; exact retention/completeness and revision endpoint contract UNKNOWN. EDB-ID is the stable-looking record identifier; uniqueness/stability policy not documented here.

**Límites, autenticación y paginación:** Raw public CSV and repository were accessible without authentication in verification. No pagination or published record/request limit for raw CSV. Website terms state API access may be suspended for abuse/excessive frequency, tokens may not be shared to evade rate limits, and subscription-based high-throughput API access may be offered; no official API URL/schema or unauthenticated API behavior verified. Do not scrape or infer endpoints; respect terms against undue automated burden.

**Identificadores, productos y versiones:** CSV header provides id (EDB-ID), description, date_published, author, type, platform, port, date_added, date_updated, verified, codes (includes vulnerability references such as CVEs in observed rows), tags, aliases and source/application URLs. Product/version details are embedded inconsistently in description/title text, not separate normalized fields. SearchSploit manual explicitly concerns SearchSploit version 4; source dataset schema/versioning policy UNKNOWN.

**Licencia y redistribución:** REVIEW_REQUIRED / conservative. Website Terms define Content broadly to include text and data, reserve IP rights, and prohibit reproducing/copying/selling/reselling/exploiting any portion of the Service or access without express written permission. No explicit open license for the metadata CSV/content was verified. Do not treat repository availability or client software licensing as a license to republish metadata; obtain legal review/permission before storing or redistributing substantial metadata. Software-client license is separate and not a grant for database content. No redistribution, commercial reuse, or publication permission for metadata verified. Terms prohibit reproduction/duplication/copying/sale/resale/exploitation of any portion of Service/access without express written permission; require compliance with third-party rights and applicable law. Attribution requirements for metadata UNKNOWN; attribution alone does not cure absent permission. API has separate usage terms and disallows sharing tokens to evade rate limits.

**Valor y limitaciones:** Useful metadata index for EDB-ID, title/description, author, dates, vulnerability codes, type/platform, verification flag and reference URLs. The wider Exploit-DB repository includes exploit and shellcode material; this entry intentionally limits scope to files_exploits.csv metadata and excludes executable PoCs. CSV fields are not guaranteed normalized; malformed CSV has been reported in the official issue tracker. No verified API, pagination, delta protocol, comprehensive normalized product/version field, content license, or redistribution grant.

**Evidencia primaria revisada:**
- <https://www.exploit-db.com/searchsploit>
- <https://www.exploit-db.com/terms>
- <https://gitlab.com/exploit-database/exploitdb>
- <https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv>
- <https://gitlab.com/exploit-database/exploitdb/-/issues/1>
- <https://www.exploit-db.com/exploits/52695>

### 99. Metasploit Framework module metadata (referencias de detección/explotación)

**Editor/publicador:** Rapid7, Inc. (repositorio rapid7/metasploit-framework; documentación generada en rapid7.github.io). **Dominio:** Vulnerability / security module metadata. **Prioridad propuesta por la ficha:** medium. **Confianza:** medium — verificados documentación primaria, catálogo HTML, repositorio, guía de referencias y COPYING; endpoints de exportación, licencias independientes del contenido, cobertura, deltas y cadencia del catálogo no verificados.

**URL canónica:** <https://github.com/rapid7/metasploit-framework>. **Documentación:** <https://rapid7.github.io/metasploit-framework/docs/modules.html>.

**Endpoints verificados:**
- <https://rapid7.github.io/metasploit-framework/docs/modules.html> — catálogo HTML navegable generado, indexa módulos actuales y categorías/rutas; no es una API de datos estructurados verificada.
- <https://github.com/rapid7/metasploit-framework> — repositorio de origen; contenidos/módulos versionados en Git.
- <https://github.com/rapid7/metasploit-framework/blob/master/docs/metasploit-framework.wiki/Module-Reference-Identifiers.md> — documentación primaria de identificadores de References.
- <https://docs.rapid7.com/metasploit/standard-api-methods-reference/> — API RPC de instancias Framework/comerciales (funcionalidad de runtime, no endpoint público de catálogo de metadatos).

**Formatos y acceso:**
- Catálogo de documentación pública: HTML; acceso web sin autenticación observado.
- Origen de metadatos: definiciones de módulos en el repositorio Git, con campos declarados dentro del código fuente Ruby; su extracción se considera no autorizada/inferible para una ingesta como dataset salvo revisión de licencia/alcance.
- Campos documentados incluyen References (p.ej. CVE, CWE, BID, MSB, EDB, GHSA, OSV, ATT&CK, URL), DisclosureDate, Name, Description, Author, Platform, Targets y Notes/AKA.
- No se verificó un endpoint público de metadatos JSON/CSV ni una exportación completa de solo metadata.

**Descarga completa:** UNKNOWN para un artefacto de metadata de descarga completa. La página HTML de documentación ofrece lista/catálogo pero no se verificó exportación estructurada ni completitud/consistencia como dump. Git clone/archivo descarga el software, que no debe descargarse según el alcance de esta investigación.

**Sincronización incremental:** UNKNOWN. No se verificó feed/delta API, cursor, webhook ni endpoint de cambios de metadata. El historial Git del repositorio permitiría estudiar revisiones, pero sincronización por ese método es implementación no documentada y requeriría revisión/descarga de contenido no autorizada aquí.

**Cadencia:** No hay cadencia documentada para regeneración del catálogo. Rapid7 publica wrap-ups de cambios de Framework; un ejemplo oficial describe cambios de una semana (13-mar-2026), pero no garantiza horario ni actualización del catálogo. REVIEW_REQUIRED antes de automatizar.

**Historial y revisiones:** GitHub ofrece historial de revisiones del repositorio; el catálogo publicado no muestra esquema de versionado/snapshot ni historial propio verificado. Cambios de cada módulo pueden vincularse a historial Git solo a nivel repositorio. Releases de GitHub no presentaban releases empaquetadas en la página consultada.

**Límites, autenticación y paginación:** Catálogo HTML observado públicamente sin login; límites de tasa, paginación programática, garantías de totalidad/estabilidad y términos de extracción masiva: UNKNOWN. RPC documentado aplica a servidor Metasploit instalado y autenticación token salvo auth.login; expone operaciones privilegiadas (incluida operación de módulos), no es API anónima de Rapid7 para cosechar metadata. No inferir ni usar scraping/API no documentada.

**Identificadores, productos y versiones:** Identidad de módulo mediante ruta/tipo (p.ej. auxiliary/exploit/post/evasion), References con namespace+ID, además de nombre, plataforma/target y campos de fecha/divulgación; guía documenta CVE/CWE/BID/MSB/EDB/US-CERT-VU/ZDI/WPVDB/PACKETSTORM/GHSA/OSV/ATT&CK/URL y AKA como Notes (deprecado como referencia). Versiones del framework pueden conocerse en el repositorio/releases/instalación; identificador/versionado específico del registro del catálogo: UNKNOWN.

**Licencia y redistribución:** Conservador: REVIEW_REQUIRED; no asumir que los metadatos/campos, documentación generada o compilación del catálogo tienen licencia de reutilización independiente. El repositorio declara BSD-3-Clause para Framework, pero COPYING avisa que la licencia no aplica a varios componentes y remite a LICENSE. La licencia del software cliente no demuestra por sí sola derechos para redistribuir/publicar el contenido o un catálogo extraído. Excluir código, PoC y cuerpos de módulos; requerir revisión legal/confirmación del editor para uso de metadata en producto/comercial. No se verificó permiso específico para redistribuir el catálogo/metadata, republicar referencias o usar la compilación en un servicio comercial. No redistribuir contenido copiado ni presentar endorsement; atribuir Rapid7 y enlazar fuente si se autoriza un uso limitado. La licencia BSD-3-clause exige conservar avisos/condiciones/disclaimer al redistribuir software cubierto y restringe uso de nombres para endorsement; no resolver por sí misma los derechos sobre datos agregados/documentación. REVIEW_REQUIRED para comercial, publicación, mirrors, datasets y extracción masiva.

**Valor y limitaciones:** Útil para descubrimiento y contexto de vulnerabilidades: referencias externas normalizadas, rutas/tipos de módulo, productos/plataformas/targets y fechas/identificadores cuando están declarados. No equivale a feed de detecciones, verificación de explotabilidad ni cobertura exhaustiva; referencias pueden ser incompletas, URLs arbitrarias y módulos abarcan auxiliary, exploit, post, payload, evasion y otros, con contenido ejecutable que queda fuera de esta ficha. Registrar solo una ficha de fuente amplia; no inferir endpoints, APIs ni scraping. Revisión solicitada: 2026-11-14.

**Evidencia primaria revisada:**
- <https://github.com/rapid7/metasploit-framework>
- <https://github.com/rapid7/metasploit-framework/blob/master/COPYING>
- <https://github.com/rapid7/metasploit-framework/blob/master/LICENSE>
- <https://rapid7.github.io/metasploit-framework/docs/modules.html>
- <https://github.com/rapid7/metasploit-framework/blob/master/docs/metasploit-framework.wiki/Module-Reference-Identifiers.md>
- <https://docs.rapid7.com/metasploit/standard-api-methods-reference/>
- <https://github.com/rapid7/metasploit-framework/releases>
- <https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-03-13-2026/>

### 100. Nuclei community templates metadata and safety references

**Editor/publicador:** ProjectDiscovery, Inc. and community contributors. **Dominio:** github.com. **Prioridad propuesta por la ficha:** medium. **Confianza:** high for documented metadata/update/signing behavior and GitHub repository endpoints; low for content licensing scope and API operational limits

**URL canónica:** <https://github.com/projectdiscovery/nuclei-templates>. **Documentación:** <https://docs.projectdiscovery.io/templates/structure>.

**Endpoints verificados:**
- <https://github.com/projectdiscovery/nuclei-templates %28public repository%29> — endpoint revisado; ver limitaciones en la ficha
- <https://api.github.com/repos/projectdiscovery/nuclei-templates/releases %28public GitHub REST releases; reviewed response showed v10.5.2, published 2026-11-12%29> — endpoint revisado; ver limitaciones en la ficha
- <https://api.github.com/repos/projectdiscovery/nuclei-templates/commits?per_page=1 %28public GitHub REST commit metadata%29> — endpoint revisado; ver limitaciones en la ficha
- <https://api.github.com/repos/projectdiscovery/nuclei-templates/license %28declares LICENSE.md / MIT; scope of template content not established%29> — endpoint revisado; ver limitaciones en la ficha
- <https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/TEMPLATES-STATS.json %28JSON summary statistics; metadata aggregate, not a canonical per-template API%29> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Individual template files are YAML using a custom, protocol-dependent DSL; documented info fields include name, author, severity, description, reference, tags and metadata.
- Public GitHub repository and GitHub REST JSON endpoints are accessible without authentication for these reads; no access guarantee or unauthenticated rate limit verified.
- GitHub release assets include checksum text; GitHub offers tagged tarball/zipball URLs, but no archive was downloaded.
- No separate documented template metadata API or purpose-built catalog endpoint verified.

**Descarga completa:** Nuclei client documents automatic retrieval of the latest community template release on execution. GitHub release metadata exposes tag tarball and zipball URLs (for example https://api.github.com/repos/projectdiscovery/nuclei-templates/tarball/v10.5.2); full archive downloadability verified from metadata only, not downloaded or tested. Individual YAML content is out of scope for this metadata-only integration.

**Sincronización incremental:** Nuclei client checks for new community template releases and downloads latest version; disable with -duc. No public documented delta/change-feed endpoint or stable per-template metadata API verified. GitHub REST commits/releases could support later implementation, but that would be a separately designed GitHub integration, not an inferred Nuclei API.

**Cadencia:** Documented client check occurs upon each Nuclei execution; repository calls itself constantly updated. No fixed release schedule/SLA verified. Reviewed latest release v10.5.2 published 2026-11-12.

**Historial y revisiones:** Git history, commit metadata and tagged releases publicly exposed via GitHub; release notes include changes and additions. Reviewed API returned latest release v10.5.2 and a recent commit record. Retention/completeness guarantees UNKNOWN.

**Límites, autenticación y paginación:** No authentication required for public repository material in reviewed endpoints. GitHub API rate limits, pagination contract for all relevant routes, archive size limits and retention/access SLAs: UNKNOWN (not verified against official GitHub API documentation here). Releases API is a broad paged collection; do not assume one response is complete. No Nuclei-specific pagination/delta/limit contract documented.

**Identificadores, productos y versiones:** Template identity is a unique YAML id; metadata may include author, severity, tags, description, references and dynamic metadata. Protocols include HTTP, DNS, File, etc. CVE/product/version details may occur in individual templates/release notes but are not guaranteed normalized fields; do not infer affected product/version solely from IDs/tags. Repository release tags identify template-set versions (reviewed v10.5.2); client is Nuclei. No stable external identifier scheme beyond template ID verified.

**Licencia y redistribución:** REVIEW_REQUIRED. GitHub license endpoint reports LICENSE.md as MIT, copyright ProjectDiscovery, Inc. 2025, but license text grants rights over Software and associated documentation; it does not clearly establish that all community-contributed detection template content is licensed identically or that third-party references/embedded material are covered. Treat template content as UNKNOWN pending per-content rights review; do not apply MIT to all template data by assumption. Nuclei client software licensing is a separate matter and not the subject of this record. REVIEW_REQUIRED before copying, republishing, commercial redistribution or publishing derived/template content. Preserve author attribution, original notices and source links where available; MIT notice applies only where confirmed to apply. External reference URLs and CVE labels are metadata, not a blanket license. Avoid storing/exposing template bodies or PoCs absent explicit rights clearance. Public availability is not permission to redistribute.

**Valor y limitaciones:** Useful curated detection-reference metadata and security signals: unique template IDs, authors, severity/tags/reference plus release summaries and aggregate stats. Templates are executable scan definitions, not authoritative vulnerability facts: false positives/negatives and intrusive behavior are possible. Safety: docs say code templates require -code; unsigned code templates are disabled, and only author- or ProjectDiscovery-signed code templates execute; signature verification protects integrity, not benign intent. Headless and fuzzing templates require explicit flags; default .nuclei-ignore excludes some templates. This record covers repository metadata and safety references only; do not fetch, parse for execution, or run template code/PoCs. Product/version coverage and content rights need item-level validation.

**Evidencia primaria revisada:**
- <https://github.com/projectdiscovery/nuclei-templates>
- <https://docs.projectdiscovery.io/templates/structure>
- <https://docs.projectdiscovery.io/opensource/nuclei/running>
- <https://docs.projectdiscovery.io/templates/reference/template-signing>
- <https://docs.projectdiscovery.io/templates/faq>
- <https://api.github.com/repos/projectdiscovery/nuclei-templates/license>
- <https://api.github.com/repos/projectdiscovery/nuclei-templates/releases>
- <https://api.github.com/repos/projectdiscovery/nuclei-templates/commits?per_page=1>
- <https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/TEMPLATES-STATS.json>
- <https://github.com/projectdiscovery/nuclei-templates/blob/main/LICENSE.md>

### 101. Packet Storm Security references

**Editor/publicador:** Packet Storm Security (publisher/operator name; legal entity UNKNOWN). **Dominio:** packetstorm.news; legacy packetstormsecurity.com. **Prioridad propuesta por la ficha:** medium — potentially valuable historical security reference, but current machine-access path and content rights are unresolved.. **Confianza:** Medium for the official archive description, RSS retirement date, stated commercial-access requirement and copyright policy; low/UNKNOWN for API specification, bulk download, exact limits, revisions and reuse rights. Reviewed 2026-11-14 as requested.

**URL canónica:** <https://packetstorm.news/>. **Documentación:** <https://packetstorm.news/help/view/4>.

**Endpoints verificados:**
- <https://packetstorm.news/> — official service homepage; general entry point only
- <https://packetstorm.news/help/view/4> — official About/FAQ describing archive and programmatic access
- <https://packetstorm.news/help/view/7> — official copyright policy
- <https://packetstorm.news/help/view/31> — official RSS decommission notice
- <https://packetstormsecurity.com/files/129341/Drupal-WordPress-Memory-Exhaustion.html> — legacy individual-entry URL shape; request presented bot validation during review
- <Threat Intelligence Feed %28API%29 and development API are mentioned, but exact URLs/endpoints: UNKNOWN; do not infer or call them> — endpoint revisado; ver limitaciones en la ficha

**Formatos y acceso:**
- Human-readable HTML pages and file-entry metadata are described on the official site.
- Site describes archive files/downloads, but downloadable artifact formats vary by entry; no complete format inventory verified.
- RSS was formerly supported but officially decommissioned 2025-10-23.
- Paid Threat Intelligence Feed (API) and development API are mentioned; schema, transport, formats, documentation and exact endpoints UNKNOWN.
- Human browsing described as free; programmatic access requires API subscription for commercial use and RSS is discontinued.

**Descarga completa:** UNKNOWN. Site describes itself as hosting the archive and offers simple downloads for entries, but no full-archive export, bulk-download URL, or complete-download procedure verified. No files/PoCs downloaded.

**Sincronización incremental:** UNKNOWN for current API. Official notice says RSS feeds were decommissioned 2025-10-23; no verified replacement endpoint, cursor/delta mechanism, webhook, or sync protocol.

**Cadencia:** Official About page says daily updates; exact schedule/SLA and API delivery cadence UNKNOWN.

**Historial y revisiones:** Site describes an archive reaching back to the 1990s and persistent historical archive. Per-record revision history, changelog, versioning semantics, deletions/tombstones and snapshot availability UNKNOWN.

**Límites, autenticación y paginación:** Official About page says extensive rate limiting/guardrails against bots and automation. Commercial offerings must use API and pay for access; RSS notice directs programmatic users to Threat Intelligence Feed and mentions development API. Authentication method, quotas, rate limits, pagination, API endpoint and pricing details UNKNOWN. Do not scrape or infer API access.

**Identificadores, productos y versiones:** Official About page says file records can carry title, author, homepage, tags, related CVEs, descriptions and noted release changes where available; tool titles may include product/version, exploit titles affected software/version and flaw type. CVE association is available but not guaranteed. Stable record ID, identifier format and coverage/completeness UNKNOWN.

**Licencia y redistribución:** Conservative: CONTENT_REVIEW_REQUIRED; no blanket open license verified. Official copyright policy says copyrighted works are housed when permission is given in the document to distribute without modification; rights may differ by item/author. Website software/client licensing is separate and UNKNOWN. Do not assume public-domain, open-content, or commercial reuse permission. No bulk redistribution, republication, commercial use, or publication of content authorized by a blanket license was verified. Official About page states commercial offerings using the site are required to use the API and pay for access; RSS page says programmatic extraction/private use is a paid service and routes users to API. This does not establish rights to redistribute underlying third-party content. Obtain API contract and item-level rights/permissions, preserve author attribution, and seek legal review before reuse or publication.

**Valor y limitaciones:** Broad security research archive/news reference with historical material and metadata useful for discovery; coverage includes tools, exploits, advisories, whitepapers and more. This record is limited to the Packet Storm archive as a source, not a verified API integration. RSS discontinued; API access details and bulk export unverified. Content can be copyrighted/third-party. Exploit references are metadata only; do not retrieve or execute payloads.

**Evidencia primaria revisada:**
- <https://packetstorm.news/>
- <https://packetstorm.news/help/view/4>
- <https://packetstorm.news/help/view/7>
- <https://packetstorm.news/help/view/31>
- <https://packetstormsecurity.com/files/129341/Drupal-WordPress-Memory-Exhaustion.html>

### 102. GitHub public PoC repositories and metadata

**Editor/publicador:** GitHub, Inc. / contributors and repository owners (content publisher varies by repository). **Dominio:** github.com. **Prioridad propuesta por la ficha:** medium. **Confianza:** medium; endpoints/términos de GitHub verificados en documentación primaria; exhaustividad, cadencia global y licencias por repo UNKNOWN/REVIEW_REQUIRED

**URL canónica:** <https://github.com/>. **Documentación:** <https://docs.github.com/en/rest>.

**Endpoints verificados:**
- <GET https://api.github.com/repos/{owner}/{repo}> — metadata de un repositorio conocido; no es búsqueda global.
- <GET https://api.github.com/repos/{owner}/{repo}/contents/{path}?ref={ref}> — metadatos/contenido por ruta/ref; lectura pública anónima permitida.
- <GET https://api.github.com/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1> — Git Trees API para recorrer árboles; sujeto a truncamiento en árboles grandes.
- <GET https://api.github.com/repos/{owner}/{repo}/commits?sha={sha}&since={ISO8601}&until={ISO8601}&per_page={n}&page={n}> — commits e historial.
- <GET https://api.github.com/repos/{owner}/{repo}/releases?per_page={n}&page={n}> — releases publicados, no tags sin release.
- <GET https://api.github.com/repos/{owner}/{repo}/tags?per_page={n}&page={n}> — tags; endpoint separado.
- <GET https://api.github.com/search/repositories?q={query}&page={n}&per_page={n}> — búsqueda de repositorios; no equivale a un corpus ni a descarga íntegra de contenidos.
- <GET https://api.github.com/repos/{owner}/{repo}/license> — detección de licencia reportada; no certifica derechos sobre todos los archivos.

**Formatos y acceso:**
- REST API JSON; Accept: application/vnd.github+json; se puede especificar X-GitHub-Api-Version (la documentación consultada muestra 2026-03-10).
- Contents: JSON codificado Base64, application/vnd.github.raw+json para bytes/raw o application/vnd.github.object+json; Git Trees devuelve JSON; tarball/zipball y archivos raw son formatos de contenido descargable.
- Acceso público documentado sin autenticación para recursos públicos; autorización/token requiere permisos de lectura apropiados para recursos privados. No se descargó ni ejecutó contenido/PoCs en esta investigación.

**Descarga completa:** UNKNOWN como descarga completa general. REST Contents solo devuelve hasta 1.000 entradas de directorio; árboles recursivos pueden truncarse. GitHub documenta archivos/archivos tar/zip por ref, pero no garantiza un mecanismo agregado único, completo y estable para el universo ‘PoC’. No se descargó contenido; cualquier descarga debe ser de metadata únicamente para este registro.

**Sincronización incremental:** Parcial: endpoints permiten listar repositorios del usuario con since/before, commits con sha/since/until, paginación y respuestas 304/ETag en endpoints compatibles. No existe un delta global de todos los repositorios públicos/PoC demostrado aquí; no inferirlo. Actualizaciones basadas en polling requieren diseño explícito, checkpoints y reconciliación.

**Cadencia:** UNKNOWN/no hay cadencia universal documentada para repositorios PoC ni para actualización del catálogo de GitHub. pushed_at/updated_at son campos de metadatos, no SLA ni feed de cambios global.

**Historial y revisiones:** Git conserva commits identificados por SHA y ramas/tags; commits son paginables (máx. 100 por página) y filtrables. Releases publicados exponen tag_name/published_at/assets; las releases no incluyen tags regulares sin release. Retención, disponibilidad inmutable y completitud histórica del repositorio pueden variar; UNKNOWN para garantías generales.

**Límites, autenticación y paginación:** Paginación REST mediante page/per_page y enlaces Link; máximo per_page 100 en endpoints documentados. Lectura pública sin autenticación; límite general REST anónimo documentado 60 solicitudes/hora por IP; autenticado normalmente 5.000/hora, además de límites secundarios, búsqueda más restringida y posibles 403/429. Contents limita directorio a 1.000 elementos; archivos >100 MB no soportados por ese endpoint. No se verificaron límites específicos adicionales del Search API aquí; revisar su documentación antes de implementación. Respetar headers, backoff y políticas vigentes.

**Identificadores, productos y versiones:** Repositorio: owner/name, id numérico, node_id, default_branch, visibility, created_at/updated_at/pushed_at; artefactos Git: SHA de commit/blob/tree, tags y refs; release: id, tag_name, published_at; licencia identificada puede incluir SPDX ID. Versiones de producto/PoC son declaradas por cada autor mediante tags/releases/README y no normalizadas ni garantizadas. Search API utiliza criterios/ranking que no establecen una taxonomía oficial de PoCs.

**Licencia y redistribución:** CONSERVATIVE / REVIEW_REQUIRED por cada repo, archivo y uso. Los términos GitHub conceden a otros usuarios licencia no exclusiva, mundial para usar/mostrar/realizar/reproducir contenido público por medio de funciones del Servicio (incl. fork); esto no es licencia abierta general para extracción, republicación o uso comercial externo. La licencia del software cliente GitHub REST es separada del contenido. Un repositorio sin licencia conserva derechos bajo copyright; licencia detectada por GitHub no es garantía jurídica ni necesariamente cubre cada archivo/tercero. Exigir revisión de LICENSE/SPDX, procedencia y términos de cada elemento antes de almacenar o republicar contenido. Metadata factual mínima y enlaces atribuibles al repo/autor son el enfoque conservador; aun así comprobar términos/políticas aplicables. No republicar código, PoCs, archivos, parches, descripciones extensas ni assets salvo licencia explícita compatible y cumplimiento de atribución/NOTICE/condiciones. No asumir que ‘público’, fork permitido dentro del Servicio o API pública autoriza extracción masiva, redistribución externa o uso comercial. Para indexación/hosting/publicación comercial: REVIEW_REQUIRED legal y políticas actuales de GitHub y del titular. Atribuir owner, nombre, URL, SHA/tag, fecha de consulta y licencia declarada; señalar modificaciones y conservar avisos cuando licencia lo requiera.

**Valor y limitaciones:** Útil como señal/índice de referencias de investigación: metadatos de repositorio, autores, temas, descripción, fechas, tags/releases y SHAs verificables, con links al origen. ‘PoC’ no es categoría oficial, los resultados no son exhaustivos ni curados; nombres/descripciones pueden ser engañosos; borrados, cambios de visibilidad, forks, licencias heterogéneas y contenido malicioso son riesgos. Limitar a metadata; no ejecutar ni descargar PoCs. Registro limitado a fuente GitHub REST pública: no confundir con un dataset oficial, corpus de explotación, GitHub Archive ni API de búsqueda de código.

**Evidencia primaria revisada:**
- <https://docs.github.com/en/rest/repos/repos>
- <https://docs.github.com/en/rest/repos/contents>
- <https://docs.github.com/en/rest/git/trees>
- <https://docs.github.com/en/rest/commits/commits>
- <https://docs.github.com/en/rest/releases/releases>
- <https://docs.github.com/en/rest/repos/repos#list-repository-tags>
- <https://docs.github.com/en/rest/search/search#search-repositories>
- <https://docs.github.com/en/rest/licenses/licenses#get-the-license-for-a-repository>
- <https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api>
- <https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api>
- <https://docs.github.com/site-policy/github-terms/github-terms-of-service>
- <https://docs.github.com/articles/licensing-a-repository>

## Licencias: tratamiento consolidado

El acceso público o gratuito no se toma como permiso de redistribución. Los permisos confirmados se limitan al contenido y alcance indicados en cada fuente; los registros agregados pueden incluir material de terceros. Cuando no se comprobó una licencia aplicable, el catálogo mantiene `review_required` o un estado más restrictivo. No se autoriza redistribución comercial o republicación por inferencia de la licencia del software cliente, repositorio o API. No se descargaron colecciones masivas ni código, PoCs, templates, shellcode o payloads.

## Incertidumbres y brechas restantes

La investigación de las 106 fichas terminó; lo que sigue pendiente es verificación específica por fuente donde se marque `UNKNOWN` o `REVIEW_REQUIRED`, no la ejecución de investigaciones que ya están completas. Persisten fuentes sin API estable, sin descarga completa, con acceso sujeto a portal/cuenta, con límites no documentados o con licencia de contenido no aclarada. La cobertura es amplia pero no exhaustiva: faltan fuentes identificadas de fabricantes adicionales, modelos/productos concretos y parte del ecosistema 4G/5G, RAN, core, SIM/eSIM, routers y electrodomésticos. Las fuentes genéricas de repositorios públicos de PoCs no forman un corpus completo ni una taxonomía oficial; solo se consideran referencias y metadatos. Cada incertidumbre queda junto a su fuente en el catálogo y el informe.

## Prioridad para los siguientes lanes

1. **D0 — permisos y procedencia:** revisar legalmente toda fuente con `review_required`, especialmente derechos de redistribución, sublicencia, uso comercial y contenido de terceros; conservar origen, revisión y avisos.
2. **D1 — fuentes estructuradas de prioridad alta:** diseñar conectores separados para CVE, NVD/CPE, KEV, EPSS, EUVD y OSV, respetando sus distintas condiciones, límites, historiales y licencias. No duplicar identificadores originales ni convertir puntuaciones en aplicabilidad.
3. **D2/D3 — advisories OT, redes e IoT:** priorizar feeds/API CSAF/CSAF-TLP verificables y fuentes oficiales de fabricante; modelar producto, modelo y versiones solo con afirmaciones exactas del publicador. Distinguir el aviso original de sus espejos.
4. **D4 — sistemas embebidos, drones, chipsets y referencias:** mantener una prioridad de investigación para fuentes sin feed estructurado; no descargar/ejecutar material explotable. Tratar avisos de divulgación (p. ej., un canal PSIRT) aparte de un dataset público.
5. **Lane de calidad de datos:** antes de implementar, validar formalmente el campo `research`, establecer decisiones de licencia por registro/artefacto y probar la idempotencia del catálogo. Ninguna ficha convierte una fuente en conector implementado.

La consolidación de fuentes no cambió `plan.md`; el PR de la rama también incluye la planificación y arquitectura de Andromeda de su commit de fundación, además de tres schemas nuevos que ya estaban en esa rama antes de esta consolidación. Esta investigación no modificó schemas preexistentes ni controles CVE; esos artefactos fundacionales forman parte explícita del alcance que revisa el PR.

## Validación y estado Git

Validaciones ejecutadas en la rama: YAML válido, catálogo conforme a `schemas/intelligence/source-catalog.schema.json`, `python -m scripts.review_knowledge --format text` PASS (0 errores/0 advertencias) y `git diff --check` PASS. La matriz completa local de CI (Ruff, pytest en Python 3.10/3.11/3.12, safety self-test, inventory guard, wheel/SBOM y onboarding aplicable) sigue pendiente antes de cualquier merge; no se despachan workflows de Actions. La consolidación de la investigación modificó el informe y el catálogo. La rama aporta además arquitectura, plan y schemas fundacionales descritos arriba. No se cambiaron controles CVE ni código de ingestión y ninguna fuente se marca como `implemented`.

## References

[1]: https://github.com/CVEProject/cvelistV5 "github.com — cvelistV5"
[2]: https://www.cve.org/downloads "www.cve.org — downloads"
[3]: https://www.cve.org/Legal/TermsOfUse "www.cve.org — TermsOfUse"
[4]: https://cveawg.mitre.org/api-docs/ "cveawg.mitre.org — api docs"
[5]: https://github.com/CVEProject/cve-schema "github.com — cve schema"
[6]: https://api.github.com/repos/CVEProject/cvelistV5 "api.github.com — cvelistV5"
[7]: https://github.com/CVEProject/cvelistV5/releases "github.com — releases"
[8]: https://nvd.nist.gov/developers/vulnerabilities "nvd.nist.gov — vulnerabilities"
[9]: https://nvd.nist.gov/developers/products "nvd.nist.gov — products"
[10]: https://nvd.nist.gov/developers/start-here "nvd.nist.gov — start here"
[11]: https://nvd.nist.gov/vuln/data-feeds "nvd.nist.gov — data feeds"
[12]: https://nvd.nist.gov/products/cpe "nvd.nist.gov — cpe"
[13]: https://nvd.nist.gov/general/cve-process "nvd.nist.gov — cve process"
[14]: https://nvd.nist.gov/developers/change-history "nvd.nist.gov — change history"
[15]: https://euvd.enisa.europa.eu/apidoc "euvd.enisa.europa.eu — apidoc"
[16]: https://euvd.enisa.europa.eu/ "euvd.enisa.europa.eu — euvd.enisa.europa.eu"
[17]: https://www.enisa.europa.eu/news/consult-the-european-vulnerability-database-to-enhance-your-digital-security "www.enisa.europa.eu — consult the european vulnerability database to enhance your digital security"
[18]: https://www.enisa.europa.eu/topics/vulnerability-services "www.enisa.europa.eu — vulnerability services"
[19]: https://www.enisa.europa.eu/about-enisa/legal-notice "www.enisa.europa.eu — legal notice"
[20]: https://cwe.mitre.org/ "cwe.mitre.org — cwe.mitre.org"
[21]: https://cwe.mitre.org/data/downloads.html "cwe.mitre.org — downloads.html"
[22]: https://cwe.mitre.org/data/index.html "cwe.mitre.org — index.html"
[23]: https://cwe.mitre.org/data/archive.html "cwe.mitre.org — archive.html"
[24]: https://cwe.mitre.org/about/termsofuse.html "cwe.mitre.org — termsofuse.html"
[25]: https://cwe.mitre.org/news/ "cwe.mitre.org — news"
[26]: https://cwe.mitre.org/news/archives/news2024.html "cwe.mitre.org — news2024.html"
[27]: https://cwe-api.mitre.org/api/v1/cwe/version "cwe-api.mitre.org — version"
[28]: https://github.com/CWE-CAPEC/REST-API-wg/blob/main/Quick%20Start.md "github.com — Quick Start.md"
[29]: https://www.cisa.gov/known-exploited-vulnerabilities-catalog "www.cisa.gov — known exploited vulnerabilities catalog"
[30]: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json "www.cisa.gov — known exploited vulnerabilities.json"
[31]: https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv "www.cisa.gov — known exploited vulnerabilities.csv"
[32]: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt "www.cisa.gov — license.txt"
[33]: https://github.com/cisagov/kev-data "github.com — kev data"
[34]: https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json "github.com — known exploited vulnerabilities schema.json"
[35]: https://cisagov.github.io/kev-data/ "cisagov.github.io — kev data"
[36]: https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print "www.cisa.gov — known exploited vulnerabilities catalog print"
[37]: https://www.first.org/epss/ "www.first.org — epss"
[38]: https://www.first.org/epss/data "www.first.org — data"
[39]: https://www.first.org/epss/api "www.first.org — api"
[40]: https://api.first.org/epss "api.first.org — epss"
[41]: https://api.first.org/#Global-parameters "api.first.org — api.first.org"
[42]: https://www.first.org/epss/faq "www.first.org — faq"
[43]: https://www.first.org/about/policies/terms "www.first.org — terms"
[44]: https://github.com/empiricalsec/epss_scores "github.com — epss scores"
[45]: https://www.cisa.gov/resources-tools/resources/stakeholder-specific-vulnerability-categorization-ssvc "www.cisa.gov — stakeholder specific vulnerability categorization ssvc"
[46]: https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf "www.cisa.gov — cisa ssvc guide 508c.pdf"
[47]: https://www.cisa.gov/ssvc-calculator "www.cisa.gov — ssvc calculator"
[48]: https://certcc.github.io/SSVC/ "certcc.github.io — SSVC"
[49]: https://github.com/CERTCC/SSVC "github.com — SSVC"
[50]: https://github.com/CERTCC/SSVC/tree/main/data "github.com — data"
[51]: https://github.com/CERTCC/SSVC/blob/main/LICENSE "github.com — LICENSE"
[52]: https://github.com/CERTCC/SSVC/releases "github.com — releases"
[53]: https://www.kb.cert.org/ "www.kb.cert.org — www.kb.cert.org"
[54]: https://certcc.github.io/VINCE-docs/Vulnerability-Note-API/ "certcc.github.io — Vulnerability Note API"
[55]: https://www.kb.cert.org/vuls/html/fieldhelp/ "www.kb.cert.org — fieldhelp"
[56]: https://www.kb.cert.org/vuls/search/ "www.kb.cert.org — search"
[57]: https://www.kb.cert.org/vuls/bypublished/desc/ "www.kb.cert.org — desc"
[58]: https://github.com/CERTCC/Vulnerability-Data-Archive "github.com — Vulnerability Data Archive"
[59]: https://github.com/CERTCC/Vulnerability-Data-Archive/blob/main/LICENSE.md "github.com — LICENSE.md"
[60]: https://www.kb.cert.org/vuls/guidance/ "www.kb.cert.org — guidance"
[61]: https://docs.vulncheck.com/community/vulncheck-kev/introduction "docs.vulncheck.com — introduction"
[62]: https://docs.vulncheck.com/community/vulncheck-kev/schema "docs.vulncheck.com — schema"
[63]: https://docs.vulncheck.com/community/vulncheck-kev/faq "docs.vulncheck.com — faq"
[64]: https://docs.vulncheck.com/community/vulncheck-kev/attribution "docs.vulncheck.com — attribution"
[65]: https://docs.vulncheck.com/community/rate-limits "docs.vulncheck.com — rate limits"
[66]: https://docs.vulncheck.com/api "docs.vulncheck.com — api"
[67]: https://docs.vulncheck.com/api/v3/indice "docs.vulncheck.com — indice"
[68]: https://www.vulncheck.com/service-terms "www.vulncheck.com — service terms"
[69]: https://docs.vulncheck.com/community "docs.vulncheck.com — community"
[70]: https://google.github.io/osv.dev/data/ "google.github.io — data"
[71]: https://google.github.io/osv.dev/api/ "google.github.io — api"
[72]: https://api.osv.dev/ "api.osv.dev — api.osv.dev"
[73]: https://storage.googleapis.com/osv-vulnerabilities/all.zip "storage.googleapis.com — all.zip"
[74]: https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv "storage.googleapis.com — modified id.csv"
[75]: https://ossf.github.io/osv-schema/ "ossf.github.io — osv schema"
[76]: https://github.com/ossf/osv-schema "github.com — osv schema"
[77]: https://github.com/google/osv.dev "github.com — osv.dev"
[78]: https://raw.githubusercontent.com/google/osv.dev/master/LICENSE "raw.githubusercontent.com — LICENSE"
[79]: https://github.com/advisories "github.com — advisories"
[80]: https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/github-advisory-database "docs.github.com — github advisory database"
[81]: https://docs.github.com/en/rest/security-advisories/global-advisories "docs.github.com — global advisories"
[82]: https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api "docs.github.com — using pagination in the rest api"
[83]: https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api "docs.github.com — rate limits for the rest api"
[84]: https://github.com/github/advisory-database "github.com — advisory database"
[85]: https://github.com/github/advisory-database/blob/main/LICENSE.md "github.com — LICENSE.md"
[86]: https://docs.github.com/en/site-policy/github-terms/github-terms-of-service "docs.github.com — github terms of service"
[87]: https://github.com/github/advisory-database/tree/main/advisories "github.com — advisories"
[88]: https://github.com/pypa/advisory-database "github.com — advisory database"
[89]: https://github.com/pypa/advisory-database/tree/main/vulns "github.com — vulns"
[90]: https://github.com/pypa/advisory-database/blob/main/LICENSE "github.com — LICENSE"
[91]: https://docs.pypi.org/api/json/ "docs.pypi.org — json"
[92]: https://docs.pypi.org/api/ "docs.pypi.org — api"
[93]: https://docs.pypi.org/using-pypi/package-security/source-code-security/ "docs.pypi.org — source code security"
[94]: https://google.github.io/osv.dev/post-v1-query/ "google.github.io — post v1 query"
[95]: https://google.github.io/osv.dev/post-v1-querybatch/ "google.github.io — post v1 querybatch"
[96]: https://policies.python.org/pypi.org/Terms-of-Service/ "policies.python.org — Terms of Service"
[97]: https://github.com/advisories?query=type%3Areviewed+ecosystem%3Anpm "github.com — advisories"
[98]: https://docs.npmjs.com/cli/v12/commands/npm-audit/ "docs.npmjs.com — npm audit"
[99]: https://docs.npmjs.com/auditing-package-dependencies-for-security-vulnerabilities/ "docs.npmjs.com — auditing package dependencies for security vulnerabilities"
[100]: https://github.com/npm/registry/blob/master/docs/REGISTRY-API.md "github.com — REGISTRY API.md"
[101]: https://github.com/github/advisory-database/blob/main/LICENSE "github.com — LICENSE"
[102]: https://docs.github.com/en/rest/repos/contents "docs.github.com — contents"
[103]: https://help.sonatype.com/en/guide-api-reference.html "help.sonatype.com — guide api reference.html"
[104]: https://sonatype.github.io/sonatype-documentation/api/guide/latest/guide-api.json "sonatype.github.io — guide api.json"
[105]: https://help.sonatype.com/en/oss-index-migration-steps.html "help.sonatype.com — oss index migration steps.html"
[106]: https://help.sonatype.com/en/vulnerability-details-rest-api.html "help.sonatype.com — vulnerability details rest api.html"
[107]: https://central.sonatype.org/faq/central-security/ "central.sonatype.org — central security"
[108]: https://central.sonatype.org/faq/what-happened-to-search-maven-org/ "central.sonatype.org — what happened to search maven org"
[109]: https://central.sonatype.org/pages/about/ "central.sonatype.org — about"
[110]: https://ossindex.sonatype.org/terms-of-use "ossindex.sonatype.org — terms of use"
[111]: https://go.dev/doc/security/vuln/database "go.dev — database"
[112]: https://vuln.go.dev/ "vuln.go.dev — vuln.go.dev"
[113]: https://vuln.go.dev/index/db.json "vuln.go.dev — db.json"
[114]: https://vuln.go.dev/index/modules.json "vuln.go.dev — modules.json"
[115]: https://vuln.go.dev/vulndb.zip "vuln.go.dev — vulndb.zip"
[116]: https://vuln.go.dev/copyright "vuln.go.dev — copyright"
[117]: https://go.dev/security/vuln/ "go.dev — vuln"
[118]: https://github.com/golang/vulndb "github.com — vulndb"
[119]: https://creativecommons.org/licenses/by/4.0/ "creativecommons.org — 4.0"
[120]: https://github.com/rustsec/advisory-db "github.com — advisory db"
[121]: https://rustsec.org/ "rustsec.org — rustsec.org"
[122]: https://rustsec.org/advisories/ "rustsec.org — advisories"
[123]: https://api.github.com/repos/RustSec/advisory-db "api.github.com — advisory db"
[124]: https://docs.rs/rustsec/ "docs.rs — rustsec"
[125]: https://github.com/rubysec/ruby-advisory-db "github.com — ruby advisory db"
[126]: https://github.com/rubysec/ruby-advisory-db/blob/master/LICENSE.txt "github.com — LICENSE.txt"
[127]: https://github.com/rubysec/ruby-advisory-db/tree/master/gems "github.com — gems"
[128]: https://github.com/rubysec/ruby-advisory-db/tree/master/rubies "github.com — rubies"
[129]: https://github.com/rubysec/rubygems-advisories "github.com — rubygems advisories"
[130]: https://rubysec.com/advisories/archives/ "rubysec.com — archives"
[131]: https://guides.rubygems.org/security/ "guides.rubygems.org — security"
[132]: https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives "docs.github.com — downloading source code archives"
[133]: https://packagist.org/apidoc "packagist.org — apidoc"
[134]: https://packagist.org/security-advisories/ "packagist.org — security advisories"
[135]: https://github.com/FriendsOfPHP/security-advisories "github.com — security advisories"
[136]: https://github.com/FriendsOfPHP/security-advisories/blob/master/LICENSE "github.com — LICENSE"
[137]: https://github.com/FriendsOfPHP/security-advisories/commits/master/ "github.com — master"
[138]: https://learn.microsoft.com/en-us/nuget/api/vulnerability-info "learn.microsoft.com — vulnerability info"
[139]: https://learn.microsoft.com/en-us/nuget/concepts/auditing-packages "learn.microsoft.com — auditing packages"
[140]: https://learn.microsoft.com/en-us/nuget/api/implementation-guide "learn.microsoft.com — implementation guide"
[141]: https://data.nuget.org/v3/index.json "data.nuget.org — index.json"
[142]: https://data.nuget.org/v3/vulnerabilities/index.json "data.nuget.org — index.json"
[143]: https://data.nuget.org/v3-vulnerabilities/2026.11.14.05.29.55/vulnerability.base.json "data.nuget.org — vulnerability.base.json"
[144]: https://docs.kernel.org/process/cve.html "docs.kernel.org — cve.html"
[145]: https://docs.kernel.org/process/security-bugs.html "docs.kernel.org — security bugs.html"
[146]: https://git.kernel.org/pub/scm/linux/security/vulns.git/ "git.kernel.org — vulns.git"
[147]: https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/ "git.kernel.org — tree"
[148]: https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/README "git.kernel.org — README"
[149]: https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/HOWTO "git.kernel.org — HOWTO"
[150]: https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/cve/README "git.kernel.org — README"
[151]: https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/LICENSES "git.kernel.org — LICENSES"
[152]: https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/cve/ "git.kernel.org — cve"
[153]: https://git.kernel.org/pub/scm/linux/security/vulns.git/log/ "git.kernel.org — log"
[154]: https://lore.kernel.org/linux-cve-announce/ "lore.kernel.org — linux cve announce"
[155]: https://www.kernel.org/releases.html "www.kernel.org — releases.html"
[156]: https://security-tracker.debian.org/ "security-tracker.debian.org — security tracker.debian.org"
[157]: https://security-tracker.debian.org/tracker/data/json "security-tracker.debian.org — json"
[158]: https://security-tracker.debian.org/tracker/source-package/dovecot "security-tracker.debian.org — dovecot"
[159]: https://salsa.debian.org/security-tracker-team/security-tracker "salsa.debian.org — security tracker"
[160]: https://www.debian.org/security/faq "www.debian.org — faq"
[161]: https://lts-team.pages.debian.net/cve-triage.html "lts-team.pages.debian.net — cve triage.html"
[162]: https://ubuntu.com/security/notices "ubuntu.com — notices"
[163]: https://ubuntu.com/security/oval "ubuntu.com — oval"
[164]: https://security-metadata.canonical.com/oval/ "security-metadata.canonical.com — oval"
[165]: https://ubuntu.com/security/notices/USN-1-1 "ubuntu.com — USN 1 1"
[166]: https://canonical.com/legal/terms "canonical.com — terms"
[167]: https://ubuntu.com/security/vex "ubuntu.com — vex"
[168]: https://access.redhat.com/security/data "access.redhat.com — data"
[169]: https://docs.redhat.com/en/documentation/red_hat_security_data_api/1.0/security_data_api-csaf "docs.redhat.com — security data api csaf"
[170]: https://docs.redhat.com/en/documentation/red_hat_security_data_api/1.0/security_data_api-security_data_api_example_script "docs.redhat.com — security data api security data api example script"
[171]: https://access.redhat.com/hydra/rest/securitydata/csaf "access.redhat.com — csaf"
[172]: https://access.redhat.com/articles/5554431 "access.redhat.com — 5554431"
[173]: https://www.suse.com/support/security/csaf/ "www.suse.com — csaf"
[174]: https://www.suse.com/support/security/oval/ "www.suse.com — oval"
[175]: https://www.suse.com/blog/suse-security-data-considerations/ "www.suse.com — suse security data considerations"
[176]: https://ftp.suse.com/pub/projects/security/csaf/ "ftp.suse.com — csaf"
[177]: https://ftp.suse.com/pub/projects/security/csaf/2026/ "ftp.suse.com — 2026"
[178]: https://ftp.suse.com/pub/projects/security/oval/ "ftp.suse.com — oval"
[179]: https://www.suse.com/support/update/ "www.suse.com — update"
[180]: https://secdb.alpinelinux.org/ "secdb.alpinelinux.org — secdb.alpinelinux.org"
[181]: https://secdb.alpinelinux.org/v3.24/ "secdb.alpinelinux.org — v3.24"
[182]: https://secdb.alpinelinux.org/v3.24/main.json "secdb.alpinelinux.org — main.json"
[183]: https://secdb.alpinelinux.org/v3.24/main.yaml "secdb.alpinelinux.org — main.yaml"
[184]: https://secdb.alpinelinux.org/v3.24/community.json "secdb.alpinelinux.org — community.json"
[185]: https://secdb.alpinelinux.org/v3.24/community.yaml "secdb.alpinelinux.org — community.yaml"
[186]: https://secdb.alpinelinux.org/license.txt "secdb.alpinelinux.org — license.txt"
[187]: https://github.com/alpinelinux/alpine-secdb "github.com — alpine secdb"
[188]: https://security.alpinelinux.org/ "security.alpinelinux.org — security.alpinelinux.org"
[189]: https://www.alpinelinux.org/about/ "www.alpinelinux.org — about"
[190]: https://docs.docker.com/scout/deep-dive/advisory-db-sources/ "docs.docker.com — advisory db sources"
[191]: https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json "api.msrc.microsoft.com — swagger.json"
[192]: https://api.msrc.microsoft.com/cvrf/v3.0/updates "api.msrc.microsoft.com — updates"
[193]: https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2025-Apr "api.msrc.microsoft.com — 2025 Apr"
[194]: https://api.msrc.microsoft.com/cvrf/v3.0/csaf/2025-Apr "api.msrc.microsoft.com — 2025 Apr"
[195]: https://www.microsoft.com/en-us/msrc/blog/2021/02/continuing-to-listen-good-news-about-the-security-update-guide-api "www.microsoft.com — continuing to listen good news about the security update guide api"
[196]: https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API "github.com — MSRC Microsoft Security Updates API"
[197]: https://msrc.microsoft.com/update-guide/ "msrc.microsoft.com — update guide"
[198]: https://www.microsoft.com/en-us/legal/terms-of-use "www.microsoft.com — terms of use"
[199]: https://support.apple.com/en-us/100100 "support.apple.com — 100100"
[200]: https://support.apple.com/en-us/102657 "support.apple.com — 102657"
[201]: https://support.apple.com/en-us/149226 "support.apple.com — 149226"
[202]: https://support.apple.com/guide/deployment/about-software-updates-depc4c80847a/web "support.apple.com — web"
[203]: https://www.apple.com/legal/sla/ "www.apple.com — sla"
[204]: https://source.android.com/docs/security/bulletin/asb-overview "source.android.com — asb overview"
[205]: https://source.android.com/docs/security/bulletin "source.android.com — bulletin"
[206]: https://source.android.com/docs/security/bulletin/2026/2026-10-01 "source.android.com — 2026 10 01"
[207]: https://source.android.com/license "source.android.com — license"
[208]: https://source.android.com/docs/setup/about/licenses "source.android.com — licenses"
[209]: https://support.google.com/chrome/a/answer/7679408?hl=en&co=CHROME_ENTERPRISE._Product%3DChromeOS "support.google.com — 7679408"
[210]: https://support.google.com/chrome/a/answer/10314655?hl=en "support.google.com — 10314655"
[211]: https://chromereleases.googleblog.com/ "chromereleases.googleblog.com — chromereleases.googleblog.com"
[212]: https://chromereleases.googleblog.com/2026/10/stable-channel-update-for-chromeos_01150416531.html "chromereleases.googleblog.com — stable channel update for chromeos 01150416531.html"
[213]: https://support.google.com/chrome/a/answer/12239814?hl=en "support.google.com — 12239814"
[214]: https://support.google.com/chrome/a/answer/6220366?hl=en "support.google.com — 6220366"
[215]: https://support.google.com/chrome/a/answer/14328032?hl=en "support.google.com — 14328032"
[216]: https://developers.google.com/terms/site-policies "developers.google.com — site policies"
[217]: https://policies.google.com/terms?hl=en-US "policies.google.com — terms"
[218]: https://chromiumdash.appspot.com/schedule "chromiumdash.appspot.com — schedule"
[219]: https://www.freebsd.org/security/advisories/ "www.freebsd.org — advisories"
[220]: https://www.freebsd.org/security/ "www.freebsd.org — security"
[221]: https://security.FreeBSD.org/advisories/FreeBSD-SA-23:07.bhyve.asc "security.FreeBSD.org — FreeBSD SA 23:07.bhyve.asc"
[222]: https://docs.freebsd.org/en/books/handbook/security/ "docs.freebsd.org — security"
[223]: https://www.freebsd.org/copyright/freebsd-doc-license/ "www.freebsd.org — freebsd doc license"
[224]: https://www.freebsd.org/security/charter/ "www.freebsd.org — charter"
[225]: https://www.freertos.org/Security/03-Vulnerabilities "www.freertos.org — 03 Vulnerabilities"
[226]: https://docs.aws.amazon.com/freertos/latest/security-updates/security-updates.html "docs.aws.amazon.com — security updates.html"
[227]: https://docs.zephyrproject.org/latest/security/vulnerabilities.html "docs.zephyrproject.org — vulnerabilities.html"
[228]: https://docs.zephyrproject.org/latest/security/security-overview.html "docs.zephyrproject.org — security overview.html"
[229]: https://www.windriver.com/security/vulnerability-responses "www.windriver.com — vulnerability responses"
[230]: https://support2.windriver.com/index.php?page=security-notices "support2.windriver.com — index.php"
[231]: https://blackberry.qnx.com/en/developers/security-reporting "blackberry.qnx.com — security reporting"
[232]: https://www.qnx.com/support/security/ "www.qnx.com — security"
[233]: https://productcert.siemens.com/ "productcert.siemens.com — productcert.siemens.com"
[234]: https://productcert.siemens.com/advisory-policy/ "productcert.siemens.com — advisory policy"
[235]: https://productcert.siemens.com/terms-of-use/ "productcert.siemens.com — terms of use"
[236]: https://cert-portal.siemens.com/productcert/rss/advisories.atom "cert-portal.siemens.com — advisories.atom"
[237]: https://cert-portal.siemens.com/productcert/html/ssa-457936.html "cert-portal.siemens.com — ssa 457936.html"
[238]: https://www.siemens.com/.well-known/security.txt "www.siemens.com — security.txt"
[239]: https://productcert.siemens.com/news/2023/07/13/deactivation-of-siemens-productcert-twitter-feed/ "productcert.siemens.com — deactivation of siemens productcert twitter feed"
[240]: https://www.rockwellautomation.com/en-us/trust-center/security-advisories.html "www.rockwellautomation.com — security advisories.html"
[241]: https://www.rockwellautomation.com/en-us/trust-center/security-advisories/advisory.SD1802.html "www.rockwellautomation.com — advisory.SD1802.html"
[242]: https://www.rockwellautomation.com/en-us/company/about-us/legal-notices/vulnerability-policy.html "www.rockwellautomation.com — vulnerability policy.html"
[243]: https://www.rockwellautomation.com/en-us/company/about-us/legal-notices/terms-and-conditions-of-access.html "www.rockwellautomation.com — terms and conditions of access.html"
[244]: https://www.se.com/ww/en/work/support/cybersecurity/security-notifications/ "www.se.com — security notifications"
[245]: https://www.se.com/ww/en/work/support/cybersecurity/security-notifications-archive/ "www.se.com — security notifications archive"
[246]: https://www.se.com/ww/en/work/support/cybersecurity/vulnerability-policy/ "www.se.com — vulnerability policy"
[247]: https://www.se.com/us/en/download/document/SEVD-2025-070-01/ "www.se.com — SEVD 2025 070 01"
[248]: https://www.se.com/ww/en/about-us/legal/terms-of-use/ "www.se.com — terms of use"
[249]: https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications "www.abb.com — alerts and notifications"
[250]: https://global.abb/group/en/technology/cyber-security/alerts-and-notifications "global.abb — alerts and notifications"
[251]: https://search.abb.com/library/Download.aspx?DocumentID=7PAA025438&LanguageCode=en&DocumentPartId=&Action=Launch "search.abb.com — Download.aspx"
[252]: https://global.abb/group/en/technology/cyber-security/report-security-vulnerabilities "global.abb — report security vulnerabilities"
[253]: https://automation.honeywell.com/us/en/support/productivity-solutions/cyber-security-notifications "automation.honeywell.com — cyber security notifications"
[254]: https://www.honeywell.com/us/en/legal/product-security "www.honeywell.com — product security"
[255]: https://www.honeywell.com/us/en/legal/terms-of-use "www.honeywell.com — terms of use"
[256]: https://www.emerson.com/en/corporate/trust-center "www.emerson.com — trust center"
[257]: https://www.emerson.com/en/corporate/coordinated-vulnerability-disclosure-policy "www.emerson.com — coordinated vulnerability disclosure policy"
[258]: https://emerson-css.my.site.com/communities/ArticleDetails?urlName=Cybersecurity-Advisories "emerson-css.my.site.com — ArticleDetails"
[259]: https://www.emerson.com/is/content/emerson/en/measurement-instrumentation/marketing/products/measurement-instrumentation/documents/emr.rmt20004.rev3.pdf "www.emerson.com — emr.rmt20004.rev3.pdf"
[260]: https://www.emerson.com/documents/automation/security-notification-cyber-security-notification-hcc-embedded-interniche-tcp-ip-stack-vulnerability-en-7831500.pdf "www.emerson.com — security notification cyber security notification hcc embedded interniche tcp ip stack vulnerability en 7831500.pdf"
[261]: https://www.emerson.com/is/content/emerson/en/final-control/flow-controls/documents/security-notification-emerson-cyber-security-notification-valvelink.pdf "www.emerson.com — security notification emerson cyber security notification valvelink.pdf"
[262]: https://www.yokogawa.com/us/solutions/products-and-services/announcements/vulpolicy/ "www.yokogawa.com — vulpolicy"
[263]: https://www.yokogawa.com/us/library/resources/white-papers/yokogawa-security-advisory-report-list/ "www.yokogawa.com — yokogawa security advisory report list"
[264]: https://www.yokogawa.com/us/solutions/solutions/safety-risk-compliance/plant-security/product-security/ "www.yokogawa.com — product security"
[265]: https://www.yokogawa.com/news/briefs/2023/2023-10-25/ "www.yokogawa.com — 2023 10 25"
[266]: https://www.yokogawa.com/us/terms/ "www.yokogawa.com — terms"
[267]: https://web-material3.yokogawa.com/1/39281/files/YSAR-26-0002-E.pdf "web-material3.yokogawa.com — YSAR 26 0002 E.pdf"
[268]: https://www.mitsubishielectric.com/psirt/ "www.mitsubishielectric.com — psirt"
[269]: https://www.mitsubishielectric.com/psirt/vulnerability/index.html "www.mitsubishielectric.com — index.html"
[270]: https://www.mitsubishielectric.com/psirt/vulnerability/all.html "www.mitsubishielectric.com — all.html"
[271]: https://www.mitsubishielectric.com/psirt/disclosurepolicy/index.html "www.mitsubishielectric.com — index.html"
[272]: https://www.mitsubishielectric.com/psirt/vulnerability/pdf/2026-006_en.pdf "www.mitsubishielectric.com — 2026 006 en.pdf"
[273]: https://www.mitsubishielectric.com/fa/about-us/security/vulnerability/index.html "www.mitsubishielectric.com — index.html"
[274]: https://www.omron.com/global/en/inquiry/vulnerability_disclosure_policy/ "www.omron.com — vulnerability disclosure policy"
[275]: https://www.omron-ap.com/vulnerability-advisory/ "www.omron-ap.com — vulnerability advisory"
[276]: https://industrial.omron.eu/en/services-support/support/vulnerability-advisory "industrial.omron.eu — vulnerability advisory"
[277]: https://automation.omron.com/en/us/about-omron-automation/cybersecurity "automation.omron.com — cybersecurity"
[278]: https://robotics.omron.com/vulnerability-advisory/ "robotics.omron.com — vulnerability advisory"
[279]: https://jvn.jp/en/ "jvn.jp — en"
[280]: https://www.beckhoff.com/secinfo "www.beckhoff.com — secinfo"
[281]: https://www.beckhoff.com/english/rss/beckhoff-ipc-security-rss-feed.xml "www.beckhoff.com — beckhoff ipc security rss feed.xml"
[282]: https://www.beckhoff.com/en-us/cybersecurity/cybersecure-with-beckhoff/ "www.beckhoff.com — cybersecure with beckhoff"
[283]: https://download.beckhoff.com/download/document/product-security/Advisories/advisory-2025-001.pdf "download.beckhoff.com — advisory 2025 001.pdf"
[284]: https://certvde.com/en/advisories/vendor/beckhoff/ "certvde.com — beckhoff"
[285]: https://github.com/cisagov/CSAF/blob/develop/csaf_files/OT/white/2016/icsa-16-278-02.json "github.com — icsa 16 278 02.json"
[286]: https://www.wago.com/global/products/automation-technology/psirt "www.wago.com — psirt"
[287]: https://www.wago.com/global/rss/psirt/rss.xml "www.wago.com — rss.xml"
[288]: https://certvde.com/en/advisories/vendor/wago/feeds/rss/ "certvde.com — rss"
[289]: https://certvde.com/en/advisories/VDE-2026-020 "certvde.com — VDE 2026 020"
[290]: https://wago.csaf-tp.certvde.com/.well-known/csaf/white/2026/vde-2026-020.json "wago.csaf-tp.certvde.com — vde 2026 020.json"
[291]: https://www.cisa.gov/news-events/ics-advisories/icsa-26-085-01 "www.cisa.gov — icsa 26 085 01"
[292]: https://www.phoenixcontact.com/en-pc/service-and-support/psirt "www.phoenixcontact.com — psirt"
[293]: https://assets.phoenixcontact.com/file/7845125c-7f20-47fb-acd9-3f7ee8802cdb/media/original?Vulnerability_handling_process_at_Phoenix_Contact.pdf "assets.phoenixcontact.com — original"
[294]: https://assets.phoenixcontact.com/file/53de810a-f3f1-454e-b444-d215626d266c/media/original?pcsa-2026-00007_vde-2026-060.pdf "assets.phoenixcontact.com — original"
[295]: https://certvde.com/en/advisories/VDE-2026-060 "certvde.com — VDE 2026 060"
[296]: https://phoenixcontact.csaftp.certvde.com/.well-known/csaf/white/2026/vde-2026-060.json "phoenixcontact.csaftp.certvde.com — vde 2026 060.json"
[297]: https://certvde.com/de/advisories/vendor/phoenixcontact/ "certvde.com — phoenixcontact"
[298]: https://assets.phoenixcontact.com/file/1c36a792-6a5f-4b99-9508-368c82097a38/media/original?107913_en_04.pdf "assets.phoenixcontact.com — original"
[299]: https://www.boschrexroth.com/en/dc/product-security/security-advisories/ "www.boschrexroth.com — security advisories"
[300]: https://www.boschrexroth.com/en/dc/product-security/ "www.boschrexroth.com — product security"
[301]: https://dc-mkt-prod.cloud.bosch.tech/xrm/media/global/company/security_advisories/bosch-sa-741752.pdf "dc-mkt-prod.cloud.bosch.tech — bosch sa 741752.pdf"
[302]: https://www.boschrexroth.com/en/au/legal-notice/ "www.boschrexroth.com — legal notice"
[303]: https://www.br-automation.com/en/service/cyber-security/cyber-security-advisories-and-notices/ "www.br-automation.com — cyber security advisories and notices"
[304]: https://www.br-automation.com/en/service/cyber-security/ "www.br-automation.com — cyber security"
[305]: https://www.br-automation.com/fileadmin/SA24P011-d8aaf02f.pdf "www.br-automation.com — SA24P011 d8aaf02f.pdf"
[306]: https://www.br-automation.com/fileadmin/SA25P002-f6a69e61.pdf "www.br-automation.com — SA25P002 f6a69e61.pdf"
[307]: https://us.codesys.com/ecosystem/security/latest-codesys-security-advisories/ "us.codesys.com — latest codesys security advisories"
[308]: https://us.codesys.com/ecosystem/security/ "us.codesys.com — security"
[309]: https://api-www.codesys.com/fileadmin/user_upload/CODESYS_Group/Ecosystem/Up-to-Date/Security/Security-Advisories/Advisory2025-08_CDS-94690.pdf "api-www.codesys.com — Advisory2025 08 CDS 94690.pdf"
[310]: https://customers.codesys.com/fileadmin/data/customers/security/Coordinated-Disclosure-Policy.pdf "customers.codesys.com — Coordinated Disclosure Policy.pdf"
[311]: https://www.codesys.com/general-terms/ "www.codesys.com — general terms"
