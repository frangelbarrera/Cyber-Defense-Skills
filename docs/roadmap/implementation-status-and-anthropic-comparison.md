# Estado de implementación y comparativa externa

**Fecha:** 2026-12-27
**Proyecto:** Cyber Defense Skills
**Estado:** diagnóstico técnico; no implica publicación ni subida remota.

## Resumen ejecutivo

Cyber Defense Skills ya tiene una base funcional de blue team: MCP local, conocimiento YAML consultable, gemelos digitales, análisis de evidencia offline, descubrimiento TCP acotado, autorización Ed25519, auditoría, inventario de endpoints, workflows DAG defensivos, conector VirusTotal read-only y propuestas de remediación sin executor.

El plan original todavía no está terminado. Lo implementado cubre una parte importante de las fases de seguridad y gobernanza, pero no equivale todavía a una plataforma universal con conectores live para todos los dominios, ni a un catálogo de conocimiento comparable en amplitud con las bibliotecas de skills más grandes.

## Estado frente al roadmap original

| Área | Estado actual | Pendiente principal |
|---|---|---|
| Fase A: autorización verificada | Implementada en gran parte: CLI Ed25519, expiración, firma canónica, single-use, replay rejection, auditoría y tests | Exponer un estado MCP descriptivo de autorización/fingerprint; reforzar la documentación para que todos los adapters usen el mismo contrato; probar explícitamente Python 3.10–3.12 y extras en entornos limpios |
| Fase B: contrato común de adapters | Parcial | Crear interfaz común `preflight/collect`, registro versionado, capability contract, budgets, cancelación, provenance y fixtures compartidos. El catálogo actual y el runner no sustituyen todavía un contrato común completo |
| Endpoint inventory | Implementado como contrato offline `cds.endpoint-inventory/1`, con digest canónico, provenance, límites y tools MCP con envelope separado para preservar la integridad | Falta el agente local no-shell que produzca inventario firmado/hash-bound de OS, paquetes, servicios, referencias de logs/SBOM y versión del collector |
| Android | Implementado de forma limitada y read-only para cuatro operaciones ADB | Inventario completo, análisis de malware, EDR/DLP y cobertura profunda siguen fuera del alcance |
| iOS | No live; solo debe comenzar con exports offline | Backup/diagnostic export parser, modelo de pairing y cualquier transporte live revisado |
| LAN/Wi-Fi | Parcial: TCP connect autorizado y exports offline | Lectores fijos de ARP/DHCP/router APIs; sin deauth, inyección ni guessing |
| Drone/UAV | Exports y skill documental | Adapter live fixed-message para MAVLink/PX4/ArduPilot, inicialmente telemetry/event-log read-only |
| OT/ICS | Gemelos, conocimiento, fixtures y análisis offline | Adapters protocol-specific passive/read-only, perfiles de seguridad y pruebas de laboratorio; ningún write |
| VirusTotal | Implementado como hash lookup HTTPS read-only | Verificación operativa con secret configurado y tests de integración controlados; no subir muestras |
| Remediación | Máquina proposal-only con hash y transiciones internas para integradores verificados. MCP solo expone creación, revisión referencial, solicitud de fases y cancelación/expiración; no puede registrar atestaciones ni alcanzar `approved_once` | Atestaciones criptográficas externas, persistencia durable, binding a policy digest, ventana de mantenimiento, failure injection y revisión independiente. Sigue prohibido implementar writes |
| Release PyPI/npm | Candidata Python 0.4.0 construida y validada; launcher npm 0.1.0 probado pero no publicado | Ejecutar matriz limpia Python 3.10/3.11/3.12, extras opcionales, SBOM, checksums y publicación coordinada solo tras aprobación explícita |

## Capacidades importantes que siguen faltando

La documentación actual todavía reconoce que no existe un scanner general de vulnerabilidades de hosts, motor de malware, SCA/SBOM scanner operativo completo, leakage scanner, process-anomaly engine, ingestión PCAP/PCAPNG conectada, fingerprinting de servicios, comprobación general de configuración ni federación de threat intelligence. Las skills pueden describir procedimientos defensivos, pero no deben presentarse como adapters operativos hasta que exista implementación, pruebas, límites y autorización.

También falta convertir el catálogo de capabilities en una matriz ejecutable única. Cada entrada debería declarar estado (`implemented`, `connector_required`, `planned`, `prohibited`), adapter/version, operaciones permitidas, entradas/salidas, safety class, límites, datos transmitidos, provenance, dependencia local, fixtures y tests. README, SECURITY.md, threat model, live catalog, skill catalog y capability registry deben generarse o validarse contra esa misma fuente para evitar contradicciones.

## Comparativa con Anthropic Cybersecurity Skills

Fuente revisada: [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills). El repositorio declara licencia Apache-2.0, estándar agentskills.io, `index.json`, mappings y una biblioteca de más de 800 skills en decenas de dominios. Su README declara mappings para MITRE ATT&CK, NIST CSF 2.0, MITRE ATLAS, MITRE D3FEND, NIST AI RMF y MITRE F3.

Su principal ventaja frente a Cyber Defense Skills es la amplitud y normalización del catálogo de conocimiento: frontmatter consistente, indexación, crosswalks de frameworks, dominios de cloud, identidad, forensics, application/API security, AI security, fraud defense, malware, detection y plataformas. Cyber Defense Skills tiene controles MCP, evidencia, provenance, autorización y límites live más específicos, pero una biblioteca de skills mucho más pequeña.

El repositorio externo también declara que incluye contenido ofensivo y dual-use, como C2, phishing y exploitation. Ese contenido no debe copiarse ni incorporarse directamente en Cyber Defense Skills. Solo son candidatos los procedimientos transformados a prevención, hardening, detección, threat hunting defensivo, respuesta, validación offline o evidencia read-only. No se deben importar payloads, instrucciones de explotación, credenciales, phishing operativo, lateral movement o C2.

La licencia Apache-2.0 puede ser compatible con un proyecto MIT, pero cualquier reutilización de archivos concretos debe conservar copyright, licencia y notices aplicables, documentar modificaciones y revisar si el archivo contiene material de terceros. La estrategia segura es implementar un esquema propio compatible y reescribir conocimiento defensivo con fuentes primarias, no copiar masivamente el repositorio externo.

## Trabajo recomendado para cerrar la brecha de conocimiento

1. Crear un esquema de skill versionado propio compatible con agenteskills.io: `skill_id`, nombre, dominio, propósito, entradas, precondiciones, pasos defensivos, evidencia esperada, límites, outputs, unknowns, safety class, referencias y mappings.
2. Crear `index.json` y `mappings/` propios para ATT&CK defensivo, NIST CSF, D3FEND, ATLAS, AI RMF, F3 y, cuando corresponda, IEC 62443, CIS Controls, ISO 27001, PCI DSS, HIPAA/HITECH y regulaciones locales. Los mappings deben ser referencias revisables, no autorización.
3. Añadir por lotes skills blue-team en este orden: endpoint/host hardening, cloud posture, IAM, web/API defense, secure SDLC/SAST/SCA/SBOM, SIEM/EDR detection, incident response, digital forensics, malware triage, identity attack-path defense, AI/LLM security, privacy/data governance, fraud defense, mobile, IoT/cameras, drones y OT/ICS.
4. Para cada lote, agregar frontmatter válido, referencias oficiales, tests de esquema, revisión de links, clasificación de contenido dual-use y un registro explícito de lo que sigue no implementado por el MCP.
5. Conectar solo los procedimientos que tengan adapter revisado. El resto debe permanecer como conocimiento consultable y no anunciar capacidad live.

## Próxima secuencia técnica

La siguiente fase debería implementar el contrato común de adapters y la matriz ejecutable; después, el collector local de endpoint inventory no-shell; luego parsers offline iOS/LAN/drone/OT y un primer adapter live de bajo riesgo por dominio. En paralelo, debe comenzar la expansión de skills y mappings con contenido reescrito y fuentes verificables. La remediación permanece proposal-only.

No se debe publicar 0.4.0 ni el launcher npm hasta completar la matriz de release, actualizar changelog/SBOM/checksums, verificar todos los extras en entornos limpios y confirmar que la documentación no sobreafirma universalidad, autonomía o remediación.
