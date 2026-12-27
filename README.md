# Cyber Defense Skills

> Plataforma defensiva y controlada por operador para análisis de evidencia, inteligencia de vulnerabilidades, operaciones read-only acotadas e integración local mediante MCP.

Cyber Defense Skills conecta un catálogo de conocimiento defensivo y herramientas locales con clientes de IA compatibles con MCP, como ChatGPT, Claude, Gemini, DeepSeek u otros clientes que soporten el protocolo. La IA puede coordinar investigaciones y explicar resultados, pero nunca sustituye la política local, el alcance aprobado, la autorización criptográfica ni la responsabilidad del operador.

**Versión local candidata:** `0.4.0`
**Python:** 3.10–3.12
**Licencia:** MIT
**Estado:** Alpha; no implica cobertura universal ni remediación autónoma.

## Capacidades disponibles

- **Inteligencia de vulnerabilidades:** consultas de metadatos CVE/NVD con enriquecimiento CISA KEV y FIRST EPSS, sin descargar el corpus completo por defecto.
- **Descubrimiento de red acotado:** TCP connect contra IPs/CIDR y puertos incluidos en una política local, con alcance exacto, aprobación por objetivo, límites y auditoría. No envía payloads ni lee banners.
- **Triage de archivos:** hashes SHA-256, SHA-1 y MD5, identificación limitada de tipo y reputación por hash cuando existe una fuente autorizada. El archivo nunca se ejecuta, renderiza, descarga ni sube.
- **VirusTotal hash-only:** consulta HTTPS read-only con `VIRUSTOTAL_API_KEY`, política local y aprobación firmada de un solo uso. Solo transmite el digest; no permite uploads ni descarga de muestras.
- **Evidencia offline:** inventarios, logs, exports de flujo, Nmap XML, datos de Windows convertidos a JSON, SQL exports, Suricata EVE, Zeek JSONL y otros formatos documentados.
- **Inventario de endpoint:** validación offline del contrato `cds.endpoint-inventory/1`, digest canónico y provenance.
- **Workflows defensivos:** DAGs acotados con adapters allowlisted, presupuestos, checkpoints, pausa y cancelación.
- **Propuestas de remediación:** propuestas declarativas con precondiciones, postcondiciones, expiración, doble confirmación, rechazo de replay y auditoría. No existe executor de escritura.
- **Skills especializadas:** vulnerabilidades, exposición de red, host evidence, malware triage, cloud, identidad, web/API, criptografía, SIEM/EDR, forensics, IoT/cámaras, drones y OT/ICS. Las skills documentales no implican que exista un conector live.

Consulta el [catálogo de capabilities](docs/coverage-matrix.md) y el [catálogo live](docs/live-operations.md) para distinguir `implemented`, `planned`, `unavailable` y `prohibited`.

## Límites de seguridad

El proyecto es exclusivamente blue team. No explota vulnerabilidades, ejecuta malware, acepta shell arbitrario, adivina credenciales, hace brute force, phishing operativo, C2, persistencia, lateral movement, fuzzing de producción, inyección de tráfico, deauthentication, uploads de muestras ni escrituras silenciosas en dispositivos, controladores o servicios de producción.

Toda operación live requiere política local, scope estructurado, operación allowlisted, aprobación interactiva y auditoría. Las aprobaciones Ed25519 demuestran integridad del payload y posesión de la clave local; no demuestran identidad legal, propiedad del objetivo ni autorización externa. La infraestructura de aislamiento del sistema operativo, VM, contenedor y red sigue siendo obligatoria.

OT/ICS, aviación, drones, vehículos, cámaras, medicina, energía, agua y otros entornos safety-critical permanecen por defecto en análisis offline, pasivo o read-only. La remediación seguirá en modo proposal-only hasta contar con registros firmados, persistencia atómica, dry-run, rollback o rechazo explícito, verificación postcondición, failure injection y revisión independiente por adapter.

## Instalación

Desde PyPI, cuando la versión esté publicada y verificada:

```bash
python -m pip install "cyber-defense-skills[mcp]"
cyber-defense-skills-mcp --workspace .
```

Desde el checkout:

```bash
git clone https://github.com/frangelbarrera/Cyber-Defense-Skills.git
cd Cyber-Defense-Skills
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,mcp]"
pytest -q
ruff check .
```

Configuración MCP local por stdio:

```json
{
  "mcpServers": {
    "cyber-defense-skills": {
      "command": "cyber-defense-skills-mcp",
      "args": ["--workspace", "."]
    }
  }
}
```

El paquete Python se llama `cyber-defense-skills`. El launcher Node.js se mantiene en `npm/` como `cyber-defense-skills-launcher`; requiere que el paquete Python esté instalado localmente y no se debe considerar publicado hasta verificar una release pública.

## Cobertura y conocimiento

El repositorio incluye conocimiento source-attributed sobre productos, vendors, protocolos, sistemas operativos, lifecycle, vulnerabilidades, técnicas ATT&CK for ICS, gemelos digitales y benchmarks sintéticos. También contiene contratos de evidencia, provenance, catálogos de fuentes y skills consultables para dominios defensivos.

La cobertura se mide explícitamente. El proyecto no es todavía un scanner general de vulnerabilidades de hosts, un motor antivirus/EDR, un SCA completo, un leakage scanner, un process-anomaly engine ni un sistema PCAP live conectado. Las entradas `planned`, `unavailable` y `connector_required` no deben presentarse como capacidades operativas.

La expansión comparativa con repositorios externos se realiza mediante reescritura defensiva, referencias y mappings propios. No se copian automáticamente skills ofensivas, payloads, C2, phishing o explotación. Consulta la [matriz de adopción segura](docs/competitive/anthropic-skill-adoption-matrix.yaml) y el [informe comparativo](docs/roadmap/implementation-status-and-anthropic-comparison.md).

### Snapshot de cobertura local

Estas cifras describen archivos y registros presentes en este repositorio; no representan cobertura universal ni compatibilidad garantizada:

| Inventario | Cobertura actual |
|---|---|
| ATT&CK for ICS | **49 declarative technique records** |
| Protocolos | **29 source-attributed protocol entries**; **35 dedicated protocol YAML profiles** |
| Productos y vendors | **76 curated product-family records** across **51 known vendors/platform publishers** |
| Digital-twin examples | **9 simulation manifests** |
| Benchmark de detección | **12 deterministic synthetic cases** |
| Host / engineering platform intelligence | 64 bounded host/embedded-OS lifecycle records across 12 families |

La [matriz de cobertura](docs/coverage-matrix.md) contiene los denominadores, fuentes, límites y evidencia de runtime de cada cifra.

## Documentación principal

- [Getting started](docs/getting-started.md)
- [Matriz de cobertura](docs/coverage-matrix.md)
- [Operaciones live defensivas](docs/live-operations.md)
- [Conectores seguros y plan de remediación](docs/roadmap/secure-connectors-and-remediation-plan.md)
- [Contrato de endpoint inventory](docs/endpoint-inventory.md)
- [Workflows defensivos](docs/defensive-workflows.md)
- [Propuestas de remediación](docs/remediation-proposals.md)
- [Conector VirusTotal hash-only](docs/virustotal-hash-connector.md)
- [Skills blue team](docs/skills-expansion.md)
- [Threat model](docs/threat-model.md)
- [Supply-chain security](docs/supply-chain-security.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Validación y releases

Antes de una release se ejecutan la suite completa, Ruff, comprobaciones de wheel y sdist, instalación limpia, validación MCP, tests del launcher npm, matriz de extras, SBOM y checksums. La versión `0.4.0` local es candidata y no se publica automáticamente desde este PR.

Las releases no deben afirmar universalidad, autonomía ofensiva ni remediación automática. El estado operativo debe coincidir con el capability registry, los catálogos, `SECURITY.md`, el threat model y la documentación.
