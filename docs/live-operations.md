# Operaciones live defensivas

CYBER-DEFENSE-SKILLS incorpora una capa de operaciones live orientada a conectar una IA con herramientas de seguridad de forma controlada. El catálogo no convierte automáticamente cada programa instalado en una herramienta autorizada: cada operación tiene un identificador, transporte, modo de ejecución, límites, estado de implementación y requisitos de aprobación.

## Catálogo y planificación

El tool MCP `list_live_tool_catalog` enumera perfiles como TCP Connect, hechos del endpoint local, análisis de hash, VirusTotal, Nmap, ClamAV, Semgrep, Trivy y fuentes de inteligencia alojadas. También comprueba si un binario local está instalado usando `PATH`, sin ejecutarlo. Nmap, ClamAV, Semgrep y Trivy disponen ahora de adaptadores locales revisados y allowlisted; VirusTotal y la inteligencia alojada siguen requiriendo un conector externo.

`plan_live_operation` crea un digest de operación y devuelve un payload exacto para aprobación. No ejecuta comandos, no abre sockets, no resuelve DNS, no abre un navegador y no sube datos. Una operación bloqueada por falta de adaptador no puede convertirse en ejecución mediante instrucciones del modelo. `execute_live_operation` consume una autorización firmada de una sola vez antes de iniciar el adaptador y no acepta campos `command`, `shell`, `argv` ni ejecutables proporcionados por el cliente.

## Indicadores

`analyze_hash_indicator` valida y normaliza MD5, SHA-1, SHA-256, SHA-384 y SHA-512. Devuelve `unknown` cuando no se ha consultado una fuente; la ausencia de un resultado nunca se interpreta como benigno. El archivo asociado no se ejecuta ni se descarga.

`analyze_url_indicator` analiza la estructura de una URL HTTP/HTTPS, detecta userinfo, HTTP en claro, IP literal, IP privada/local y puertos no predeterminados. Es análisis parse-only: no hay DNS, HTTP, redirects ni descarga de contenido.

## Frontera de ejecución

Las operaciones live implementadas siguen usando los controles existentes de scope, policy, aprobaciones firmadas, auditoría y workflow. TCP Connect y el perfil Nmap son las operaciones activas de red; Nmap usa `-Pn`, `-n`, `-sT`, `-sV`, `--version-light` y límites de reintentos/tiempo, por lo que requiere aprobación exacta por objetivo y puerto. ClamAV no ejecuta cuarentena ni eliminación; Semgrep no aplica autofix; Trivy no hace pulls de imágenes, usa credenciales ni modifica archivos. VirusTotal y proveedores alojados siguen catalogados como dependientes de conectores.

La remediación automática, la instalación de firewalls, los parches, los cambios de configuración, el aislamiento de hosts, la subida de muestras, la detonación de malware y la ejecución de comandos arbitrarios no forman parte de este contrato. Los resultados son evidencia acotada y no veredictos de ausencia de vulnerabilidades. La siguiente fase es añadir preflight explícito por adaptador, cancelación cooperativa y conectores de reputación con TTL, provenance y conflictos entre fuentes.
