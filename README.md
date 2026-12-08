# 🛡️ NetRecon Pro v4.0

![Python](https://img.shields.io/badge/Python-3-blue)
![Platform](https://img.shields.io/badge/Platform-Linux-orange)
![Version](https://img.shields.io/badge/Version-4.0-green)
![Security](https://img.shields.io/badge/Category-Cybersecurity-red)

## 📌 Descripción

NetRecon Pro v4.0 es una herramienta automatizada de reconocimiento y enumeración de redes desarrollada en Python, orientada a auditorías de seguridad informática y pentesting autorizado.

Esta versión incorpora una metodología de escaneo en dos etapas, análisis de conectividad ICMP, identificación de servicios y generación automática de informes técnicos y ejecutivos en formatos PDF y HTML.

## 🚀 Características principales

- Validación de direcciones IPv4.
- Análisis de conectividad mediante 10 paquetes ICMP.
- Estimación del sistema operativo mediante TTL.
- Medición de pérdida de paquetes.
- Identificación de latencia mínima, promedio y máxima.
- Escaneo de los 65 535 puertos TCP.
- Enumeración selectiva de servicios y versiones.
- Procesamiento automático de resultados XML.
- Registro del tiempo de ejecución por fase.
- Clasificación preventiva de prioridades de seguridad.
- Recomendaciones técnicas de mitigación.
- Generación automática de informes PDF y HTML.
- Almacenamiento independiente de cada análisis.

## 🆕 Mejoras de la versión 4.0

| Característica | v3.2 | v4.0 |
|---|---|---|
| Paquetes ICMP | 1 | 10 |
| Escaneo TCP | Una etapa | Dos etapas |
| Temporización Nmap | Predeterminada | T4 |
| Progreso detallado | Limitado | Activado |
| Medición de latencia | No | Sí |
| Pérdida de paquetes | No | Sí |
| Tiempo por fase | No | Sí |
| Enumeración selectiva | No explícita | Sí |
| Informes PDF y HTML | Sí | Sí |

## 🛠️ Tecnologías utilizadas

| Tecnología | Función |
|---|---|
| Python 3 | Automatización del reconocimiento |
| Nmap | Descubrimiento y enumeración |
| ICMP | Análisis de conectividad |
| TTL | Estimación del sistema operativo |
| ReportLab | Generación de informes PDF |
| XML | Procesamiento de resultados |
| HTML y CSS | Presentación de informes web |
| Subprocess | Ejecución de comandos del sistema |

## ⚙️ Requisitos

- Linux / Kali Linux.
- Python 3.
- Nmap.
- Ping (iputils).
- Librería ReportLab.
- Privilegios de administrador.
- Autorización para analizar los equipos objetivo.

## 📥 Instalación

Instalar las dependencias del sistema:

```bash
sudo apt update
sudo apt install nmap python3 python3-reportlab iputils-ping
```

## ▶️ Ejecución

```bash
sudo python3 NetRecon_v4.py
```

El programa solicitará las direcciones IPv4 que se desean analizar y la confirmación de autorización correspondiente.

## 🔄 Metodología de funcionamiento

### Fase 01 — Reconocimiento ICMP

Se realiza un análisis de conectividad mediante 10 paquetes ICMP.

Información recopilada:

- Time To Live (TTL).
- Sistema operativo probable.
- Porcentaje de pérdida de paquetes.
- Latencia mínima.
- Latencia promedio.
- Latencia máxima.
- Tiempo de ejecución.

### Fase 02 — Descubrimiento de puertos

Se realiza un escaneo completo de los 65 535 puertos TCP mediante Nmap.

El objetivo es identificar los puertos abiertos y determinar la superficie de exposición del activo.

### Fase 03 — Enumeración de servicios

Se realiza un segundo análisis limitado a los puertos abiertos identificados durante la fase anterior.

Información recopilada:

- Puerto.
- Protocolo.
- Estado.
- Servicio.
- Producto.
- Versión.
- Información adicional.

Si no se identifican puertos abiertos, se omite esta fase.

### Fase 04 — Procesamiento de resultados

Python procesa los archivos XML generados por Nmap y organiza los resultados para su presentación.

### Fase 05 — Análisis de seguridad

Se generan recomendaciones preventivas según los servicios identificados y su exposición.

### Fase 06 — Generación de informes

Se generan automáticamente los informes técnicos en formatos PDF y HTML.

## 📈 Flujo de funcionamiento

```mermaid
flowchart TD
    A[Inicio] --> B[Validación de IPv4 y autorización]
    B --> C[Reconocimiento ICMP]
    C --> D[Estimación del sistema operativo]
    D --> E[Descubrimiento de puertos TCP]
    E --> F{Puertos abiertos}
    F -->|Sí| G[Enumeración de servicios]
    F -->|No| H[Procesamiento de resultados]
    G --> H
    H --> I[Recomendaciones de seguridad]
    I --> J[Conclusión ejecutiva]
    J --> K[Informe PDF]
    J --> L[Informe HTML]
```

## 📊 Clasificación preventiva

| Servicio | Puerto habitual | Prioridad |
|---|---|---|
| AJP | 8009 | Alta |
| SMB | 139 / 445 | Alta |
| FTP | 21 | Alta |
| Telnet | 23 | Alta |
| MySQL | 3306 | Alta |
| PostgreSQL | 5432 | Alta |
| SSH | 22 | Media |
| HTTP / HTTPS | 80 / 443 / 8080 | Media |
| Otros servicios | Variable | Por evaluar |

Las prioridades son preventivas y no representan una clasificación de severidad CVSS.

## 📑 Informes generados

Los informes contienen las siguientes secciones:

1. Resumen ejecutivo.
2. Identificación del host.
3. Inventario de puertos y servicios.
4. Distribución gráfica de servicios.
5. Observaciones técnicas y recomendaciones.
6. Conclusión ejecutiva.

## ⏱️ Métricas de rendimiento

La herramienta registra:

- Tiempo de reconocimiento ICMP.
- Tiempo de descubrimiento de puertos.
- Tiempo de enumeración de servicios.
- Tiempo total de escaneo Nmap.
- Tiempo acumulado del análisis.

Estas métricas permiten evaluar el rendimiento de cada fase.

## 📁 Estructura del proyecto

```text
NetRecon/
├── NetRecon_v4.py
├── README.md
├── imagenes/
│   ├── ejecucion.png
│   ├── informe_pdf.png
│   └── informe_html.png
└── informes/
    └── NetRecon_Fecha_Hora/
        ├── Informe_Tecnico.pdf
        └── Informe_Web.html
```

## 📸 Evidencias de funcionamiento

### Ejecución de la herramienta

<img width="1357" height="163" alt="image" src="https://github.com/user-attachments/assets/88413fcd-d38d-44d6-8ec3-ed8a5c7239b3" />

<img width="326" height="201" alt="image" src="https://github.com/user-attachments/assets/0e923e42-2bc6-42b4-b463-d6dedc7ef503" />


### Informe técnico PDF

<img width="1618" height="863" alt="image" src="https://github.com/user-attachments/assets/a5ced9b5-4bbe-4016-9b58-22c778b54e7c" />


### Informe web HTML

<img width="1639" height="821" alt="image" src="https://github.com/user-attachments/assets/70f00ce5-1512-4cda-8592-eaa7246a6456" />


## 📋 Limitaciones

- La identificación del sistema operativo mediante TTL es referencial.
- No incluye escaneo de puertos UDP.
- No realiza explotación de vulnerabilidades.
- No confirma directamente vulnerabilidades CVE.
- Las prioridades requieren validación técnica.
- El tiempo de ejecución depende de la infraestructura y las condiciones de red.
- La mejora de rendimiento requiere validación experimental.

## 🗺️ Roadmap

- [x] Reconocimiento mediante ICMP.
- [x] Identificación del sistema operativo mediante TTL.
- [x] Escaneo completo de puertos TCP.
- [x] Enumeración de servicios en dos etapas.
- [x] Generación de informes PDF y HTML.
- [x] Registro de métricas de ejecución.
- [ ] Comparación experimental de rendimiento.
- [ ] Interfaz gráfica.
- [ ] Exportación de resultados CSV y JSON.
- [ ] Dashboard interactivo.

## ⚠️ Aviso legal

Esta herramienta ha sido desarrollada con fines educativos, profesionales y de investigación en ciberseguridad.

Su utilización debe limitarse a laboratorios controlados, sistemas propios o infraestructuras que cuenten con autorización expresa para realizar pruebas de seguridad.

## 👨‍💻 Autor

**Francis Cisneros**

Proyecto orientado a la automatización de procesos de reconocimiento, enumeración y documentación de auditorías de seguridad informática.

## 📌 Versión actual

**NetRecon Pro v4.0**

---

⭐ Si este proyecto te resulta útil, puedes apoyar el repositorio otorgándole una estrella.
