# PhishMind  
Phishing Intelligence System – URL Threat Analysis

PhishMind es un sistema de detección y análisis de phishing en tiempo real orientado a evaluar la confiabilidad de dominios y URLs mediante técnicas de análisis estático, resolución DNS, verificación de certificados SSL/TLS, geolocalización IP y reputación de dominios.

El proyecto está diseñado con fines académicos y prácticos, enfocado en ciberseguridad, análisis de amenazas y prevención de fraudes digitales.

---

## Objetivos del proyecto

- Analizar URLs para identificar posibles amenazas de phishing
- Diferenciar dominios legítimos de dominios sospechosos
- Obtener información técnica del dominio analizado
- Calcular un puntaje de confianza basado en múltiples factores
- Servir como base para investigación y mejora de modelos antifraude

---

## Funcionalidades

- Resolución de nombre de dominio (DNS)
- Obtención de direcciones IP asociadas
- Reverse DNS
- Geolocalización por IP
- Identificación de ASN y organización
- Verificación de certificado SSL/TLS
- Análisis de antigüedad del dominio
- Evaluación de legitimidad mediante listas de dominios confiables
- Cálculo de puntaje de confianza
- Interfaz web interactiva para análisis de URLs

---

## Ejemplo de salida del sistema

```json
{
  "domain": "aulavirtual.unsm.edu.pe",
  "ips": ["104.21.x.x", "172.67.x.x"],
  "reverse_dns": "cloudflare.com",
  "country": "United States",
  "asn": "AS13335",
  "organization": "Cloudflare, Inc.",
  "ssl": {
    "valid": true,
    "issuer": "Sectigo Limited",
    "expires_in_days": 82
  },
  "domain_age_days": 3420,
  "score": 55,
  "status": "Sospechoso"
}
