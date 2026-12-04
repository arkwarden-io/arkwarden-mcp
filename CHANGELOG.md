# Changelog

This file is maintained by [release-please](https://github.com/googleapis/release-please)
from [Conventional Commits](https://www.conventionalcommits.org/). Manual edits above
the seeded entry below will be preserved.

The 0.1.1 and 0.1.2 sections below were written in the repository this one was
split from. Neither was ever published to npm: the only version released so far
is 0.1.0, and the next one is 0.2.0, which removes support for the 2025 protocol
revision and changes what `verified` means in `infraweaver_verify_evidence`.

## [0.3.0](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.0...v0.3.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* rename Infraweaver to Arkwarden across code, config and wire identifiers ([#45](https://github.com/arkwarden-io/arkwarden-mcp/issues/45))
* **http:** the HTTP transport no longer uses INFRAWEAVER_API_TOKEN or INFRAWEAVER_MCP_AUTH_TOKEN (a warning is logged if either is set). Each client must send its own iwvr_ token as the bearer; a non-loopback bind now requires only INFRAWEAVER_MCP_ALLOWED_ORIGINS.
* **tools:** infraweaver_remediate is disabled by default. Deployments that use it must set INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS=1.
* **http:** a deployment that binds a non-loopback address must set INFRAWEAVER_MCP_ALLOWED_ORIGINS to a comma-separated list of origins, or the server refuses to start.
* verified is false unless the signing key matches a pinned fingerprint; use integrityVerified for the previous meaning. signature.fingerprintSha256 is the fingerprint derived from the key.

### Features

* add .gitattributes for consistent line endings across platforms ([b948e68](https://github.com/arkwarden-io/arkwarden-mcp/commit/b948e68bad6a9d0b43167648d5e68eceb6f323a5f26085b941839732be6da023))
* add .gitnexusrc configuration and update AGENTS.md documentation ([b6e1348](https://github.com/arkwarden-io/arkwarden-mcp/commit/b6e1348e18730856368843163ce90d24fa7f0db5498d2620c13ce26ad0b4ab9b))
* add commit message convention guidelines ([0ebe398](https://github.com/arkwarden-io/arkwarden-mcp/commit/0ebe398e8f16122c78bcad689344757d7e1c0715d53d54dd744b2a301f0e170b))
* add content-hash contract and tests for canonicalization and verification ([0493a99](https://github.com/arkwarden-io/arkwarden-mcp/commit/0493a99d06a1c14eb0261372271478c700d2ecc10f6153c3265ecaa76930a692))
* add knip for dependency analysis and update package.json ([98bd8ca](https://github.com/arkwarden-io/arkwarden-mcp/commit/98bd8ca922c8e463b57e84395fffd900addbfc6976a4748baed5e7c84ffc3412))
* enhance error handling and documentation for API failures and evidence verification ([660bb2c](https://github.com/arkwarden-io/arkwarden-mcp/commit/660bb2c0d2698e17c2a3405c8b217546c5fde096c796a940e2bb45eb2ece7e33))
* enhance error messages for API failures and update versioning configuration ([5a34723](https://github.com/arkwarden-io/arkwarden-mcp/commit/5a34723dc8da25560ec379425ee043e510e8d70fcaa0ae894dbd6f485c3618ae))
* enhance verification process and error handling in evidence bundles ([c7200b4](https://github.com/arkwarden-io/arkwarden-mcp/commit/c7200b4d3a27171d107542340bb13207aa9e11f4114a6cd8eb841c98b36e648f))
* **http:** forward each client's own token in hosted mode ([fffb0b6](https://github.com/arkwarden-io/arkwarden-mcp/commit/fffb0b66215c75675b49d55a299a4173c36e60c924163feda70c0a64910b64f7))
* **http:** refuse a non-loopback bind without an allowed-origins list ([3c7c925](https://github.com/arkwarden-io/arkwarden-mcp/commit/3c7c925c477f0c109c034a280877bc2d5b3c24c88daf4d3fe277d0b673490dc0))
* improve error handling in verifyKeylessBundle for unparseable certificates and add tests for verification behavior ([04caba3](https://github.com/arkwarden-io/arkwarden-mcp/commit/04caba3196c61296fd77941bf7b594cc5406ac90013c142c6914d37b49e674ab))
* initial commit of infraweaver-mcp server ([968e233](https://github.com/arkwarden-io/arkwarden-mcp/commit/968e23365c0a42ed79668f871fbb9aa8e581fb77161028fdae77ea41bc8db40c))
* **keyless:** verify the signed evidence bundle instead of per-file DSSE attestations ([#39](https://github.com/arkwarden-io/arkwarden-mcp/issues/39)) ([6088888](https://github.com/arkwarden-io/arkwarden-mcp/commit/608888885b2f2e08d799dd437134c9a4404dbe941618324a14ff94a82b6bf3fa))
* require a contributor licence agreement and offer a commercial licence ([#35](https://github.com/arkwarden-io/arkwarden-mcp/issues/35)) ([25dd3e8](https://github.com/arkwarden-io/arkwarden-mcp/commit/25dd3e8882f6938838868607ddf703635222183bd5c03c4cbb24cc7a5467b851))
* **tools:** turn write tools off unless INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS is set ([4d2e5f3](https://github.com/arkwarden-io/arkwarden-mcp/commit/4d2e5f34d00e704acdb418cf325d02434091be381068495f6128285e3d0f91b4))
* update findings handling to accurately reflect open states and excluded counts in analysis ([f28addc](https://github.com/arkwarden-io/arkwarden-mcp/commit/f28addcd5f99b8fc88df7a21cc55c11873120527fa4b90f2dd5ccfdf8d6b030c))
* updated the mcp protocol to v2 ([bc1e6e4](https://github.com/arkwarden-io/arkwarden-mcp/commit/bc1e6e46921f2779a75f6858cb3fb0cbd230644103781d08661781a63678b158))


### Bug Fixes

* answer OPTIONS before the body parser, clean Cloud text and say when a keyless signature binds no file ([6b667c1](https://github.com/arkwarden-io/arkwarden-mcp/commit/6b667c1fe72e34fa563541c7bafb9b8fbb5441da8cc4cf98b6ee09d0e90bfd56))
* change interface exports to improve consistency in client.ts, badge.ts, keylessVerify.ts, findings.ts ([98bd8ca](https://github.com/arkwarden-io/arkwarden-mcp/commit/98bd8ca922c8e463b57e84395fffd900addbfc6976a4748baed5e7c84ffc3412))
* check the bearer before reading a body, bound shutdown and tighten start-up and bind checks ([#4](https://github.com/arkwarden-io/arkwarden-mcp/issues/4)) ([7e8ac51](https://github.com/arkwarden-io/arkwarden-mcp/commit/7e8ac517c6a8b53e8a4574d4d4720520e463869dc1d7a3af6654c5a99ccfd474))
* clear the shipped-dependency advisories and gate CI on audit, coverage and the smoke test ([#7](https://github.com/arkwarden-io/arkwarden-mcp/issues/7)) ([46a0fcb](https://github.com/arkwarden-io/arkwarden-mcp/commit/46a0fcb5e809afc821403097f8aa663646d0b4981e68f0968869f37f29287d34))
* confine request paths, cap response size and refuse redirects and untrusted text overflow ([#5](https://github.com/arkwarden-io/arkwarden-mcp/issues/5)) ([14c60b7](https://github.com/arkwarden-io/arkwarden-mcp/commit/14c60b7e1a913fa9c0c643e20eea3d5047a6301177ad2be4bc1f3926cb0ef371))
* **health:** read a 'not verified' badge as the not-verified posture, not unknown ([#37](https://github.com/arkwarden-io/arkwarden-mcp/issues/37)) ([2eca15c](https://github.com/arkwarden-io/arkwarden-mcp/commit/2eca15c33241284d639d22d8e1b68e48d7306718dbd78105847d2ce63f5d3a21))
* **health:** report an answer that is not a badge as an error, not as no public report ([27fda5d](https://github.com/arkwarden-io/arkwarden-mcp/commit/27fda5df7204bc9e5a9598e41f0be5e47d18fb4c3230783cff256c016072272f))
* **http:** check each hosted token with the Cloud before any work ([#32](https://github.com/arkwarden-io/arkwarden-mcp/issues/32)) ([3457b0c](https://github.com/arkwarden-io/arkwarden-mcp/commit/3457b0cb0fa789e91925b7cfd97f1c16f7202d063ebfda9c3624f0a2757646e4))
* **http:** check tokens with whoami and limit new checks per address ([#33](https://github.com/arkwarden-io/arkwarden-mcp/issues/33)) ([96accc2](https://github.com/arkwarden-io/arkwarden-mcp/commit/96accc2fbdc2ce441181009478cdf8439a350d81fc37963a06750b71ab644693))
* **http:** refuse to start off loopback unless the trusted proxy hop count is set explicitly ([#34](https://github.com/arkwarden-io/arkwarden-mcp/issues/34)) ([1d31c99](https://github.com/arkwarden-io/arkwarden-mcp/commit/1d31c99a52271d6a2ade8fb154e2ee65e5ff26f97ea1dfa8fb3b5a6aea315c37))
* refuse repeated and __proto__ keys in a bundle, log tool calls and drop unpublished source maps ([#18](https://github.com/arkwarden-io/arkwarden-mcp/issues/18)) ([47c9378](https://github.com/arkwarden-io/arkwarden-mcp/commit/47c9378be9e5569ad8481881db632bfb4676af6fec74784fb26ea244bdbc30ef))
* report keyless and evidence verification truthfully and default to the infraweaver.io host ([#3](https://github.com/arkwarden-io/arkwarden-mcp/issues/3)) ([5aba0f9](https://github.com/arkwarden-io/arkwarden-mcp/commit/5aba0f99d7f669b55b4a5e21260f5f022db2c691417a1db2ac24ef10f14fa666))
* sanitise every Cloud-supplied finding field and pin severity to the known set ([#6](https://github.com/arkwarden-io/arkwarden-mcp/issues/6)) ([7976a82](https://github.com/arkwarden-io/arkwarden-mcp/commit/7976a82f73a6b3ae86f0bd3a2bde21a918ecd051f2952b8d098f16dc5f8232d0))
* sanitize control characters in detached signature note ([bc621bb](https://github.com/arkwarden-io/arkwarden-mcp/commit/bc621bbbf1ffcb7f4e9a0505214dacc67cb7f901b7647424d9c648a01c2b6dcf))
* stop reporting unassessed or unparsed Cloud results as clean ([#2](https://github.com/arkwarden-io/arkwarden-mcp/issues/2)) ([5a2947a](https://github.com/arkwarden-io/arkwarden-mcp/commit/5a2947adba0803e0563546fa6de3c650bd93840661522da481595baeeb75bb4a))
* stop waiting on release() at shutdown after a short deadline ([4d7ebd2](https://github.com/arkwarden-io/arkwarden-mcp/commit/4d7ebd29e0ed69b46396b29b78b9b3e05f1d527bf51743f803d3945a5c7ddee1))
* update logger to remove warn level and adjust logging in stdio.ts ([98bd8ca](https://github.com/arkwarden-io/arkwarden-mcp/commit/98bd8ca922c8e463b57e84395fffd900addbfc6976a4748baed5e7c84ffc3412))
* update Node.js version and disable credential persistence in CI workflows ([5c20571](https://github.com/arkwarden-io/arkwarden-mcp/commit/5c205712c893256ec7e8309246a5b0906bff3b43b91c6435bb189375c1b0fb05))
* updated the parsePositiveInt function and enhance runContext with tests ([945e7ea](https://github.com/arkwarden-io/arkwarden-mcp/commit/945e7ea6d3888f4764d1f34793755dc0fa0072b7921c70ac10520a916dd3a2e0))


### Performance

* **findings:** cache the parsed BOM and revalidate it with the ETag ([a861e6b](https://github.com/arkwarden-io/arkwarden-mcp/commit/a861e6bae8e2642212d5ca12a314311f550a76882a27764b80697bbf5c092dfe))


### Documentation

* describe which tools validate Cloud responses, the CI gates, the lint setup and the evidence:read scope ([#31](https://github.com/arkwarden-io/arkwarden-mcp/issues/31)) ([17a53cb](https://github.com/arkwarden-io/arkwarden-mcp/commit/17a53cbb57230c6afccf84e9a4a406427a56b0b693f1e2f56e267428c6756521))
* name the shared packages by their public @arkwarden/* scope in the contracts ([#2](https://github.com/arkwarden-io/arkwarden-mcp/issues/2)) ([0090cc9](https://github.com/arkwarden-io/arkwarden-mcp/commit/0090cc9fad3f0f3e273bb01d4e598c6f418d19b1ffd1024b627f5f4deaecff78))
* **protocol:** say the v2 SDK packages first shipped as 2.0.0 and are versioned separately now ([#26](https://github.com/arkwarden-io/arkwarden-mcp/issues/26)) ([b6133ad](https://github.com/arkwarden-io/arkwarden-mcp/commit/b6133ad1b980ee001f7af545f42e5d071ea346086338d0322872a8b0c50fd725))
* say the server ships no published evidence pin yet ([dc6ed16](https://github.com/arkwarden-io/arkwarden-mcp/commit/dc6ed167483c7f837ed6fbebde0a3190999455bb2dfda53e3409bfa29538b312))
* state the pre-1.0 bump rules the release config applies ([4192cf3](https://github.com/arkwarden-io/arkwarden-mcp/commit/4192cf33ffac55090b9104d0597f26d80d73c791903fa3664f160bfa198d9104))
* use the Infraweaver Action and Infraweaver MCP server names ([#36](https://github.com/arkwarden-io/arkwarden-mcp/issues/36)) ([9558316](https://github.com/arkwarden-io/arkwarden-mcp/commit/9558316f1e678238f99794a766a7ba1e52798487bf1db8d224a854e31938af69))


### Chores

* rename Infraweaver to Arkwarden across code, config and wire identifiers ([#45](https://github.com/arkwarden-io/arkwarden-mcp/issues/45)) ([9afc557](https://github.com/arkwarden-io/arkwarden-mcp/commit/9afc5577c70ea92bb5e438a704eac07ba850fe09d5741287bb67135da3c08ea4))

## [0.2.0](https://github.com/infraweaver-io/infraweaver-mcp/compare/v0.1.0...v0.2.0) (2026-12-01)


### ⚠ BREAKING CHANGES

* **http:** the HTTP transport no longer uses INFRAWEAVER_API_TOKEN or INFRAWEAVER_MCP_AUTH_TOKEN (a warning is logged if either is set). Each client must send its own iwvr_ token as the bearer; a non-loopback bind now requires only INFRAWEAVER_MCP_ALLOWED_ORIGINS.
* **tools:** infraweaver_remediate is disabled by default. Deployments that use it must set INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS=1.
* **http:** a deployment that binds a non-loopback address must set INFRAWEAVER_MCP_ALLOWED_ORIGINS to a comma-separated list of origins, or the server refuses to start.
* verified is false unless the signing key matches a pinned fingerprint; use integrityVerified for the previous meaning. signature.fingerprintSha256 is the fingerprint derived from the key.

### Features

* add .gitattributes for consistent line endings across platforms ([54d44db](https://github.com/infraweaver-io/infraweaver-mcp/commit/54d44db687959ef227b137adb4281a5079449444))
* add .gitnexusrc configuration and update AGENTS.md documentation ([95f862b](https://github.com/infraweaver-io/infraweaver-mcp/commit/95f862b342acd21a6e8c5cf09de9a731d2ac7aaa))
* add commit message convention guidelines ([e54a7bb](https://github.com/infraweaver-io/infraweaver-mcp/commit/e54a7bb9ff947b16a65c50dcb3d795122787e1c6))
* add content-hash contract and tests for canonicalization and verification ([4ba7a98](https://github.com/infraweaver-io/infraweaver-mcp/commit/4ba7a9862e8fc27ff545479c7fdcb39eaae1c2f7))
* add knip for dependency analysis and update package.json ([0635af3](https://github.com/infraweaver-io/infraweaver-mcp/commit/0635af3959a09d5baf35f3a91be9aa5c7ff672fa))
* enhance error handling and documentation for API failures and evidence verification ([7235908](https://github.com/infraweaver-io/infraweaver-mcp/commit/7235908d5d4033b263e6e0cc3e562aaf1049aced))
* enhance error messages for API failures and update versioning configuration ([6fe5da8](https://github.com/infraweaver-io/infraweaver-mcp/commit/6fe5da8f35174fe757b9feaf091b408913e7fd83))
* enhance verification process and error handling in evidence bundles ([e04e21e](https://github.com/infraweaver-io/infraweaver-mcp/commit/e04e21ee02ef2ae0eaa8f97ccb6e01da6542f975))
* **http:** forward each client's own token in hosted mode ([a84ff8c](https://github.com/infraweaver-io/infraweaver-mcp/commit/a84ff8c593686f2bcd584a3209714038b8527c00))
* **http:** refuse a non-loopback bind without an allowed-origins list ([5e602f5](https://github.com/infraweaver-io/infraweaver-mcp/commit/5e602f5a6a34162589336c2306a7efb2655f88cb))
* improve error handling in verifyKeylessBundle for unparseable certificates and add tests for verification behavior ([e06c354](https://github.com/infraweaver-io/infraweaver-mcp/commit/e06c3546c28a39334b9552ff6689a8d15e44cc4a))
* initial commit of infraweaver-mcp server ([2ff53e4](https://github.com/infraweaver-io/infraweaver-mcp/commit/2ff53e423aca5365a3aadbd521f2f8d42681a2ce))
* **keyless:** verify the signed evidence bundle instead of per-file DSSE attestations ([#39](https://github.com/infraweaver-io/infraweaver-mcp/issues/39)) ([4fbbb8e](https://github.com/infraweaver-io/infraweaver-mcp/commit/4fbbb8eef09ba48afbfe5643ded8fcd7f8180cb1))
* require a contributor licence agreement and offer a commercial licence ([#35](https://github.com/infraweaver-io/infraweaver-mcp/issues/35)) ([5eed3a2](https://github.com/infraweaver-io/infraweaver-mcp/commit/5eed3a2dd61cf177833e3211a219054710066334))
* **tools:** turn write tools off unless INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS is set ([d4ddb00](https://github.com/infraweaver-io/infraweaver-mcp/commit/d4ddb0049a4ea1344b5b049702048d28739f3056))
* update findings handling to accurately reflect open states and excluded counts in analysis ([ca308a1](https://github.com/infraweaver-io/infraweaver-mcp/commit/ca308a1c9e89d4e1f63998bf58aa85651c571f58))
* updated the mcp protocol to v2 ([c439885](https://github.com/infraweaver-io/infraweaver-mcp/commit/c4398855683fa3432a1b825c1db3254d2e29a22b))


### Bug Fixes

* answer OPTIONS before the body parser, clean Cloud text and say when a keyless signature binds no file ([f89efcc](https://github.com/infraweaver-io/infraweaver-mcp/commit/f89efcc851964afb186928d05658fb327d439a95))
* change interface exports to improve consistency in client.ts, badge.ts, keylessVerify.ts, findings.ts ([0635af3](https://github.com/infraweaver-io/infraweaver-mcp/commit/0635af3959a09d5baf35f3a91be9aa5c7ff672fa))
* check the bearer before reading a body, bound shutdown and tighten start-up and bind checks ([#4](https://github.com/infraweaver-io/infraweaver-mcp/issues/4)) ([cfa463d](https://github.com/infraweaver-io/infraweaver-mcp/commit/cfa463dc6b2d397597750d0d22468a068b20a30c))
* clear the shipped-dependency advisories and gate CI on audit, coverage and the smoke test ([#7](https://github.com/infraweaver-io/infraweaver-mcp/issues/7)) ([91171be](https://github.com/infraweaver-io/infraweaver-mcp/commit/91171be1fd20b6462c53220886212ac6c146768f))
* confine request paths, cap response size and refuse redirects and untrusted text overflow ([#5](https://github.com/infraweaver-io/infraweaver-mcp/issues/5)) ([0fe987e](https://github.com/infraweaver-io/infraweaver-mcp/commit/0fe987ee791b3d75c4513a58d2beb64d624916b4))
* **health:** read a 'not verified' badge as the not-verified posture, not unknown ([#37](https://github.com/infraweaver-io/infraweaver-mcp/issues/37)) ([af4b877](https://github.com/infraweaver-io/infraweaver-mcp/commit/af4b87793eaa272b8a663eb717fbe557e87b06ea))
* **health:** report an answer that is not a badge as an error, not as no public report ([bd106e4](https://github.com/infraweaver-io/infraweaver-mcp/commit/bd106e4896e0b6fc562993f5cbd1c31062b6eb93))
* **http:** check each hosted token with the Cloud before any work ([#32](https://github.com/infraweaver-io/infraweaver-mcp/issues/32)) ([5779c43](https://github.com/infraweaver-io/infraweaver-mcp/commit/5779c4360cc6c6dc1c292d211424fba401dff347))
* **http:** check tokens with whoami and limit new checks per address ([#33](https://github.com/infraweaver-io/infraweaver-mcp/issues/33)) ([108098f](https://github.com/infraweaver-io/infraweaver-mcp/commit/108098f7ba27b1f84d13b616206df68514716fb0))
* **http:** refuse to start off loopback unless the trusted proxy hop count is set explicitly ([#34](https://github.com/infraweaver-io/infraweaver-mcp/issues/34)) ([4ef9835](https://github.com/infraweaver-io/infraweaver-mcp/commit/4ef983538545640c3addc5d255c5ff6a916185d5))
* refuse repeated and __proto__ keys in a bundle, log tool calls and drop unpublished source maps ([#18](https://github.com/infraweaver-io/infraweaver-mcp/issues/18)) ([57151af](https://github.com/infraweaver-io/infraweaver-mcp/commit/57151af57ac53a49676b363f473fc900c986e29f))
* report keyless and evidence verification truthfully and default to the infraweaver.io host ([#3](https://github.com/infraweaver-io/infraweaver-mcp/issues/3)) ([00797d0](https://github.com/infraweaver-io/infraweaver-mcp/commit/00797d0f73d39ce6ef2c57a06e46bd3dec62fdee))
* sanitise every Cloud-supplied finding field and pin severity to the known set ([#6](https://github.com/infraweaver-io/infraweaver-mcp/issues/6)) ([fdeb7a8](https://github.com/infraweaver-io/infraweaver-mcp/commit/fdeb7a89cd2b9a7da5dc5b987c2bffd8e68e5b0a))
* sanitize control characters in detached signature note ([b3001dc](https://github.com/infraweaver-io/infraweaver-mcp/commit/b3001dcc315b59b64659fa4da52dfd0f0d4690dc))
* stop reporting unassessed or unparsed Cloud results as clean ([#2](https://github.com/infraweaver-io/infraweaver-mcp/issues/2)) ([588016f](https://github.com/infraweaver-io/infraweaver-mcp/commit/588016f5464faf35e6c2f3a3cdd365bf1e5b9eb5))
* stop waiting on release() at shutdown after a short deadline ([2252fef](https://github.com/infraweaver-io/infraweaver-mcp/commit/2252fef31b5ccbe7b7d1536f2ad9f68e26b6709c))
* update logger to remove warn level and adjust logging in stdio.ts ([0635af3](https://github.com/infraweaver-io/infraweaver-mcp/commit/0635af3959a09d5baf35f3a91be9aa5c7ff672fa))
* update Node.js version and disable credential persistence in CI workflows ([901ba7f](https://github.com/infraweaver-io/infraweaver-mcp/commit/901ba7f04adaf6d104719cdd45f1ef10ff6fadbe))
* updated the parsePositiveInt function and enhance runContext with tests ([4410d6b](https://github.com/infraweaver-io/infraweaver-mcp/commit/4410d6b3a6036c96cfc410ed4f8198afb4f28768))


### Performance

* **findings:** cache the parsed BOM and revalidate it with the ETag ([2f99041](https://github.com/infraweaver-io/infraweaver-mcp/commit/2f99041603a231c8bb95a0b6d28d90512faf0cde))


### Documentation

* describe which tools validate Cloud responses, the CI gates, the lint setup and the evidence:read scope ([#31](https://github.com/infraweaver-io/infraweaver-mcp/issues/31)) ([bae3555](https://github.com/infraweaver-io/infraweaver-mcp/commit/bae3555ee7eddc8f802a1687354a70640b5bb42e))
* **protocol:** say the v2 SDK packages first shipped as 2.0.0 and are versioned separately now ([#26](https://github.com/infraweaver-io/infraweaver-mcp/issues/26)) ([a26e39d](https://github.com/infraweaver-io/infraweaver-mcp/commit/a26e39d3e83c27b3f347d70a9ae46414b17e2702))
* say the server ships no published evidence pin yet ([dd985e9](https://github.com/infraweaver-io/infraweaver-mcp/commit/dd985e9be567212f79e16cf7edde7cb7c2decfd5))
* state the pre-1.0 bump rules the release config applies ([c96024c](https://github.com/infraweaver-io/infraweaver-mcp/commit/c96024c05e54ba3076f078536cb2eac56c8c6239))
* use the Infraweaver Action and Infraweaver MCP server names ([#36](https://github.com/infraweaver-io/infraweaver-mcp/issues/36)) ([ec8dd12](https://github.com/infraweaver-io/infraweaver-mcp/commit/ec8dd12ae5b6b437c941559d2be78dfde4f6d792))

## [0.1.2](https://github.com/infraweaver/infraweaver-mcp/compare/v0.1.1...v0.1.2) (2026-07-10)

### Features

* **examples:** :sparkles: add example environment and remediation documentation ([02cda53](https://github.com/infraweaver/infraweaver-mcp/commit/02cda53b672f05c61b920b8b14902757453f2c15))
* **security:** :sparkles: add HTTP transport access control helpers ([6ee2e02](https://github.com/infraweaver/infraweaver-mcp/commit/6ee2e0265782f45fdcda783efa3f72eb090c7acb))
* **tools:** :sparkles: introduce remediation tool for handling findings ([6ee2e02](https://github.com/infraweaver/infraweaver-mcp/commit/6ee2e0265782f45fdcda783efa3f72eb090c7acb))
* **verify:** :sparkles: add keyless verification for Sigstore attestations ([6ee2e02](https://github.com/infraweaver/infraweaver-mcp/commit/6ee2e0265782f45fdcda783efa3f72eb090c7acb))

### Bug Fixes

* **package:** :bug: update package name to match repository structure ([87e2d1a](https://github.com/infraweaver/infraweaver-mcp/commit/87e2d1a4d3c56f79d20bdd35677920631a5c204c))
* **workflow:** :bug: enhance npm publishing with OIDC trusted publishing ([87e2d1a](https://github.com/infraweaver/infraweaver-mcp/commit/87e2d1a4d3c56f79d20bdd35677920631a5c204c))

## [0.1.1](https://github.com/infraweaver/infraweaver-mcp/compare/v0.1.0...v0.1.1) (2026-07-07)

### Features

* **tools:** :sparkles: initial commit of infraweaver-mcp server ([b42c687](https://github.com/infraweaver/infraweaver-mcp/commit/b42c687cd08d10b7975c05d8633d51726de8e01c))

## 0.1.0

### Features

* Initial infraweaver Cloud MCP server on the official `@modelcontextprotocol/sdk`.
* Tools: `infraweaver_health_score`, `infraweaver_verify_evidence`, `infraweaver_run_context`,
  `infraweaver_findings`, `infraweaver_evidence_export`, `infraweaver_crosswalk`.
* stdio transport (`infraweaver-mcp`) and Streamable HTTP transport (`infraweaver-mcp-http`)
  with session management, DNS-rebinding protection, and opt-in CORS.
* Offline Ed25519 evidence verification (hash recompute + signature check).
* Unit tests for the verifier, findings flattening, badge parsing, and config.
