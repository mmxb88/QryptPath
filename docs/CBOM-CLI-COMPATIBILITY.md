# CycloneDX CLI 0.33.1 — unresolved conversion defect

Status: **BLOCKED for CLI conversion**. JSON input validation is successful. Do not use CLI-converted CBOMs as trustworthy migration evidence. The independent CycloneDX Python 11.12.0 qualification is a separate successful interoperability route, not proof that the .NET CLI works.

## Evidence

- QryptPath run [48172722023](https://github.com/mmxb88/QryptPath/actions/runs/48172722023), artifact 16223681029, SHA-256 `6c88d4e9e4c31c61c66f6b56d0569890bf81dea187f0cdaf008869505e444773`. Downloaded and independently checked: 13,281 bytes, six members, all CRCs valid.
- `input_json_valid=true`, `json_roundtrip_qualified=false`, `xml_roundtrip_qualified=false`. The artifact includes input, direct JSON, XML, round-trip JSON, tool identity, and exact semantic differences.
- CLI [v0.33.1](https://github.com/CycloneDX/cyclonedx-cli/releases/tag/v0.33.1) Linux x64, SHA-256 `bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746`; official release API still identifies this as latest on 2026-12-08.
- Independent [Python interoperability run 48177824412](https://github.com/mmxb88/QryptPath/actions/runs/48177824412) passed both baseline and conflicting-certificate fixtures.

## Root-cause analysis

CLI [project dependencies](https://github.com/CycloneDX/cyclonedx-cli/blob/v0.33.1/src/cyclonedx/cyclonedx.csproj) pin CycloneDX.Utils and CycloneDX.Spdx.Interop at 12.1.2. Inspection of the corresponding .NET library tag identifies the following likely serialization defects consistent with all observed differences:

| Observed conversion error | Relevant upstream implementation |
|---|---|
| Absent classicalSecurityLevel becomes 0 | AlgorithmProperties.ClassicalSecurityLevel is non-nullable int |
| Absent nistQuantumSecurityLevel becomes 0 | AlgorithmProperties.NistQuantumSecurityLevel is non-nullable int |
| Absent key state becomes string null | RelatedCryptoMaterialProperties.State is non-nullable KeyState |
| XML contains forbidden xsi:nil for executionEnvironment and implementationPlatform | Optional nullable enum properties are exposed directly as XmlElement without omission guards |

Sources: [AlgorithmProperties.cs at v12.1.2](https://github.com/CycloneDX/cyclonedx-dotnet-library/blob/v12.1.2/src/CycloneDX.Core/Models/Algorithms/AlgorithmProperties.cs), [RelatedCryptoMaterialProperties.cs at v12.1.2](https://github.com/CycloneDX/cyclonedx-dotnet-library/blob/v12.1.2/src/CycloneDX.Core/Models/Crypto/RelatedCryptoMaterialProperties.cs).

## Suggested upstream correction — not yet built or qualified

Preserve absence separately from explicit zero and explicit enum values. Use nullable backing properties for optional strengths and key state; use non-nullable XML proxy properties guarded by ShouldSerialize methods, following the existing Primitive_XML pattern. Also guard absent execution environment and implementation platform. Verify JSON null omission, XML omission, and Protobuf compatibility with the existing field numbers. Do not assume a simple default-value suppression is safe: an explicit zero is meaningful and must survive serialization.

Regression cases must distinguish absent strength from explicit zero, preserve known key states, reject unknown fabricated states, and validate XML and JSON against the official 1.6 schemas. Both the original QryptPath fixture and conflicting-observation fixture must preserve all observed semantics. No production data is required.

## Reproduction and release policy

Use the exact input.json from the archived synthetic artifact and official digest-pinned binary:

```sh
./cyclonedx validate --input-file input.json --input-format json --input-version v1_6 --fail-on-errors
./cyclonedx convert --input-file input.json --input-format json --output-file direct.json --output-format json --output-version v1_6
./cyclonedx convert --input-file input.json --input-format json --output-file converted.xml --output-format xml --output-version v1_6
./cyclonedx validate --input-file converted.xml --input-format xml --input-version v1_6 --fail-on-errors
```

The original input validates; the direct conversion invents optional values, and the XML validation rejects nil fields. Retain the strict failed conversion qualification rather than weakening it, hiding it or reporting a false green. Never fabricate strength or key state in the exporter merely to accommodate this consumer. No patched upstream build has been qualified; no external issue has been submitted.

Supported laboratory route: original QryptPath JSON; independent Python-library round trips qualified on two fixtures. These are not production-import assurances or authorization to distribute the Windows binary.
