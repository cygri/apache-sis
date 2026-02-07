# XXE Vulnerability Analysis: Apache Jena's Exposure via Apache SIS

## Background

Commit `5bfa162bd56edb7d41d56a0c926592964d31d83b` (2025-12-13, Martin Desruisseaux) fixed an
XML External Entity (XXE) vulnerability in Apache SIS by hardening `XMLInputFactory` usage.
The fix first shipped in **SIS 1.6**. Apache Jena's `jena-geosparql` module depends on
**SIS 1.4**, which does not contain this fix.

This document analyzes whether Jena is vulnerable through its use of SIS.

## The SIS Fix

The commit sets `FEATURE_SECURE_PROCESSING` and restricts `ACCESS_EXTERNAL_DTD` (blocking the
`file:` protocol) on `XMLInputFactory` in three locations:

| Location | Module | Trigger |
|----------|--------|---------|
| `InputFactory.java` (static singleton) | `sis-metadata` | JAXB unmarshalling via `XML.unmarshal()`, `CRS.fromXML()`, `GeodeticObjectFactory.createFromXML()` |
| `StaxDataStore.inputFactory()` | `sis-storage-xml` | Opening XML-based data stores (e.g., GPX files) |
| `XMLMetadata.toXML()` | `sis-storage-geotiff` | Parsing XML metadata embedded in GeoTIFF tags |

Before this fix, all three paths used default `XMLInputFactory` instances with no XXE
protections, allowing an attacker-controlled XML document to exfiltrate local files via
`file:` URI entity references in DTD declarations.

## Jena's Usage of SIS

Jena's `jena-geosparql` depends on a single SIS artifact: **`sis-referencing`**. The SIS APIs
it calls are:

| SIS API | Jena call site | Purpose |
|---------|----------------|---------|
| `CRS.forCode()` | `SRSInfo.java`, `MathTransformRegistry.java` | CRS lookup by EPSG code |
| `CRS.findOperation()` | `MathTransformRegistry.java` | Find coordinate transform between CRSs |
| `CRS.getDomainOfValidity()` | `SRSInfo.java` | Get geographic bounds of a CRS |
| `DirectPosition2D` | `GeometryWrapper.java` | Construct points for coordinate transformation |
| `Units` / `Quantities` | `UnitsOfMeasure.java`, `UnitsRegistry.java` | Unit-of-measure handling |

### CRS lookup path (no XML involved)

`CRS.forCode("EPSG:4326")` resolves through:

1. `AuthorityFactories.ALL.createCoordinateReferenceSystem(code)`
2. `EPSGFactory` → `EPSGDataAccess` → **SQL queries** against the embedded EPSG database
3. Fallback: `EPSGFactoryFallback` — hardcoded Java objects, also no XML

The EPSG lookup chain contains zero XML imports and never invokes `XML.unmarshal()` or any
`XMLInputFactory`.

## Reachability of Vulnerable Code Paths

| Vulnerable path | SIS module | Jena depends on module? | Called by Jena? |
|-----------------|------------|------------------------|-----------------|
| `InputFactory` / JAXB unmarshalling | `sis-metadata` | Transitively | **No** — Jena never calls `XML.unmarshal()`, `CRS.fromXML()`, or `GeodeticObjectFactory.createFromXML()` |
| `StaxDataStore.inputFactory()` | `sis-storage-xml` | **No** | **No** |
| `XMLMetadata.toXML()` | `sis-storage-geotiff` | **No** | **No** |

## Jena's Own GML Parser Is Independently Hardened

Jena parses GML geometry literals (`geo:gmlLiteral`) using its own `GMLReader` class with
JDOM2's `SAXBuilder` — completely independent of SIS's XML infrastructure. This parser
already has XXE protections:

```java
// jena-geosparql/.../parsers/gml/GMLReader.java
private static SAXBuilder newSAXBuilder() {
    SAXBuilder builder = new SAXBuilder();
    builder.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    builder.setFeature("http://xml.org/sax/features/external-general-entities", false);
    builder.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
    builder.setExpandEntities(false);
    return builder;
}
```

The only SIS interaction during GML parsing is a `CRS.forCode()` call to resolve the
geometry's SRS — which, as established above, is SQL-based.

## Conclusion

**Jena's `jena-geosparql` is not vulnerable to this XXE issue**, despite depending on a
pre-fix version of SIS (1.4). The reasons are:

1. Jena uses SIS exclusively for CRS lookups, coordinate transforms, and unit handling —
   all computational/SQL-based operations with no XML parsing.
2. Jena does not depend on the SIS modules containing two of the three vulnerable code paths
   (`sis-storage-xml`, `sis-storage-geotiff`).
3. The third vulnerable path (`InputFactory` in `sis-metadata`) is only reachable via
   `XML.unmarshal()` and related methods, which Jena never calls.
4. Jena's own GML parser uses an independently XXE-hardened `SAXBuilder`.
