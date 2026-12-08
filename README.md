# 🛡️ NetRecon Pro v3.2

## 📌 Descripción

NetRecon Pro es una herramienta de reconocimiento y enumeración de redes desarrollada en Python, orientada a auditorías de seguridad informática y pentesting autorizado.

Automatiza la identificación de hosts, la estimación de sistemas operativos mediante TTL, el escaneo de puertos TCP y la detección de servicios mediante Nmap.

## 🚀 Características principales

- Identificación de hosts activos.
- Estimación del sistema operativo mediante TTL.
- Escaneo de los 65 535 puertos TCP.
- Identificación de servicios, productos y versiones.
- Procesamiento automático de resultados XML.
- Clasificación preventiva de prioridades de seguridad.
- Recomendaciones técnicas de mitigación.
- Generación automática de informes PDF y HTML.
- Registro independiente de cada análisis.

## 🛠️ Tecnologías utilizadas

| Tecnología | Función |
|---|---|
| Python 3 | Lenguaje de programación |
| Nmap | Escaneo de puertos y servicios |
| ReportLab | Generación de informes PDF |
| XML | Procesamiento de resultados |
| HTML y CSS | Presentación de informes web |
| ICMP / TTL | Reconocimiento del sistema operativo |

## ⚙️ Requisitos

- Sistema operativo Linux o Kali Linux.
- Python 3.
- Nmap.
- Librería ReportLab.
- Conectividad con los equipos autorizados.

## 📥 Instalación

Instalar las dependencias necesarias:

```bash
sudo apt update
sudo apt install nmap python3 python3-pip
```

Instalar ReportLab en el entorno Python:

```bash
pip install reportlab
```

## ▶️ Ejecución

```bash
python3 NetRecon.py
```

El programa solicitará las direcciones IPv4 que se desean analizar y la confirmación de autorización correspondiente.

## 🔄 Flujo de funcionamiento

1. Ingreso y validación de direcciones IPv4.
2. Reconocimiento del host mediante PING.
3. Obtención del TTL.
4. Estimación del sistema operativo.
5. Escaneo de puertos y servicios mediante Nmap.
6. Procesamiento de resultados.
7. Generación de recomendaciones preventivas.
8. Exportación de informes técnicos.

## 📊 Informes generados

El programa genera automáticamente dos archivos:

- **Informe_Tecnico.pdf**
- **Informe_Web.html**

Cada informe contiene:

- Resumen ejecutivo.
- Identificación del host.
- Inventario de puertos y servicios.
- Distribución gráfica de servicios.
- Observaciones técnicas.
- Recomendaciones de seguridad.
- Conclusión ejecutiva.

## 📁 Estructura de archivos

```text
NetRecon/
├── NetRecon.py
├── README.md
└── informes/
    └── NetRecon_Fecha_Hora/
        ├── Informe_Tecnico.pdf
        └── Informe_Web.html
```

## 📸 Evidencias de funcionamiento

### Ejecución de la herramienta

<!-- Agregar captura de la terminal -->

### Informe técnico PDF

<!-- Agregar captura del informe PDF -->

### Informe web HTML

<!-- Agregar captura del informe HTML -->

## 📋 Limitaciones

- El reconocimiento mediante TTL es referencial.
- No incluye escaneo de puertos UDP.
- No realiza explotación de vulnerabilidades.
- Las prioridades son preventivas y no equivalen a una clasificación CVSS.
- La detección de puertos abiertos no confirma la existencia de vulnerabilidades.

## ⚠️ Aviso legal

Esta herramienta ha sido desarrollada con fines educativos, profesionales y de investigación en ciberseguridad.

Su utilización debe limitarse exclusivamente a laboratorios controlados, sistemas propios o infraestructuras que cuenten con autorización expresa para realizar pruebas de seguridad.

## 👨‍💻 Autor

**Francis Cisneros**

Proyecto orientado a la automatización de procesos de reconocimiento, enumeración y documentación de auditorías de seguridad informática.

## 📌 Versión

**NetRecon Pro v3.2**

---

⭐ Si este proyecto te resulta útil, puedes apoyar el repositorio otorgándole una estrella.
