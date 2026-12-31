# Changelog

## [0.2.9](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.8...v0.2.9) (2026-12-31)


### Documentation

* install the server once, outside the repository, instead of running it with npx ([#79](https://github.com/arkwarden-io/arkwarden-mcp/issues/79)) ([974e3fc](https://github.com/arkwarden-io/arkwarden-mcp/commit/974e3fcb7eebef10f1e0b0aa9003a5bad43ef12723e781f09aac5ebb0b232a88))

## [0.2.8](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.7...v0.2.8) (2026-12-30)


### Bug Fixes

* name the findings arkwarden_remediate leaves out and say which PR the status follows ([#75](https://github.com/arkwarden-io/arkwarden-mcp/issues/75)) ([72a199f](https://github.com/arkwarden-io/arkwarden-mcp/commit/72a199fb0a6e7c9d397825ef0111971a209947d6321db56a19e620639ba6e110))
* refuse listen streams and bundle folders reached through links ([#76](https://github.com/arkwarden-io/arkwarden-mcp/issues/76)) ([44e8332](https://github.com/arkwarden-io/arkwarden-mcp/commit/44e8332942349223a1fe9c7abc6f0a347f6ef843910ca21004ae497a3c2257dc))

## [0.2.7](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.6...v0.2.7) (2026-12-28)


### Features

* **http:** cap how many requests one organisation may have in flight ([#68](https://github.com/arkwarden-io/arkwarden-mcp/issues/68)) ([7517f2b](https://github.com/arkwarden-io/arkwarden-mcp/commit/7517f2b47555ec0617c2642d9d1ca59bcad79529fe5fffea6c8f7f86d88d752f))


### Bug Fixes

* connect clients that still open with the 2025 initialize handshake ([#69](https://github.com/arkwarden-io/arkwarden-mcp/issues/69)) ([8402464](https://github.com/arkwarden-io/arkwarden-mcp/commit/8402464e753d08f0a2c5a1105f6cef2d02596cf870412a8c9b9c40ec122d0266))


### Documentation

* **readme:** name the page where an API token is made ([#66](https://github.com/arkwarden-io/arkwarden-mcp/issues/66)) ([c9dfcdf](https://github.com/arkwarden-io/arkwarden-mcp/commit/c9dfcdf48d1b5dd368c3f2f804c8d10bd9a9ff61998b87afb2690cf7d78e8e89))
* **security:** add safe harbour for good-faith research ([#58](https://github.com/arkwarden-io/arkwarden-mcp/issues/58)) ([141cdad](https://github.com/arkwarden-io/arkwarden-mcp/commit/141cdad5b2bd6a4d22125165287bbb7fdb5d9b5531798748efa337e530188129))
* show the black and white logo in the README ([#74](https://github.com/arkwarden-io/arkwarden-mcp/issues/74)) ([b8457f8](https://github.com/arkwarden-io/arkwarden-mcp/commit/b8457f8ab4457036d4c883d3039f621b9a4de9dfded8384252589d86cbad9771))

## [0.2.6](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.5...v0.2.6) (2026-12-23)


### Bug Fixes

* **deps:** update hono, minimatch, cross-spawn and semver past their published advisories ([#54](https://github.com/arkwarden-io/arkwarden-mcp/issues/54)) ([b745d13](https://github.com/arkwarden-io/arkwarden-mcp/commit/b745d131870599635a222e292c53fd203482218b6dca75cc27cd0a7bf9ef59fd))
* **deps:** update the MCP server SDK to 2.5.0 and Sigstore verification to 4.1.5 ([#56](https://github.com/arkwarden-io/arkwarden-mcp/issues/56)) ([37ada96](https://github.com/arkwarden-io/arkwarden-mcp/commit/37ada961ab2780aab5f0b4612d10f33a7410ccd6494b053171ef18941a6dd02c))


### Documentation

* use the current command names and say no signing key is built in ([#57](https://github.com/arkwarden-io/arkwarden-mcp/issues/57)) ([6fffc63](https://github.com/arkwarden-io/arkwarden-mcp/commit/6fffc63e6ad0b45c2f041bea132843aae7f5c998ea9b94867e7609d4992bb713))

## [0.2.5](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.4...v0.2.5) (2026-12-23)


### Features

* add arkwarden_policy_rules so agents can read the organisation's own rules ([#51](https://github.com/arkwarden-io/arkwarden-mcp/issues/51)) ([baa7689](https://github.com/arkwarden-io/arkwarden-mcp/commit/baa76899431c452712feec661dc5a16823fd41f487ec7a56ff94092d287e1fd5))

## [0.2.4](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.3...v0.2.4) (2026-12-22)


### Bug Fixes

* **release:** wait for npm to serve a new version before listing it in the MCP registry ([#50](https://github.com/arkwarden-io/arkwarden-mcp/issues/50)) ([494c4a5](https://github.com/arkwarden-io/arkwarden-mcp/commit/494c4a551f64bcd9c05a4fe68d7d294af7078674ded8c514752dac57bd5c9f44))


### Documentation

* drop the note about the package's former name ([#48](https://github.com/arkwarden-io/arkwarden-mcp/issues/48)) ([142710d](https://github.com/arkwarden-io/arkwarden-mcp/commit/142710ded9b9875008d8d447666432680454ec42753a14d9a226c9adec9f9a81))

## [0.2.3](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.2...v0.2.3) (2026-12-22)


### Bug Fixes

* **package:** leave developer packages out of the published shrinkwrap ([#47](https://github.com/arkwarden-io/arkwarden-mcp/issues/47)) ([a77107e](https://github.com/arkwarden-io/arkwarden-mcp/commit/a77107ea10b30a7e4970a6dab634689788f38b013c8d52031062865a9f55dfd4))
* **tools:** tell an agent when a repository was never scanned, and put each answer's words in the structured result ([#45](https://github.com/arkwarden-io/arkwarden-mcp/issues/45)) ([74983ba](https://github.com/arkwarden-io/arkwarden-mcp/commit/74983baa1efb2730ec5aa07470de5632c85ff77166b29cb0cf7cee0e6754c435))

## [0.2.2](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.1...v0.2.2) (2026-12-21)


### Documentation

* point the package homepage and registry website at the MCP docs page ([#43](https://github.com/arkwarden-io/arkwarden-mcp/issues/43)) ([d810e84](https://github.com/arkwarden-io/arkwarden-mcp/commit/d810e8492f4608f76fd3573af3eab9c4cea0470efae7e917f9e2401d04d45182))

## [0.2.1](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.2.0...v0.2.1) (2026-12-16)


### Documentation

* say the old infraweaver-mcp package is no longer on npm ([#34](https://github.com/arkwarden-io/arkwarden-mcp/issues/34)) ([88a6260](https://github.com/arkwarden-io/arkwarden-mcp/commit/88a62606991c006cd6b912bf3280538622e57b2f07a68a6248c0851fa34aaa4a))
* say to set the trusted proxy count behind a proxy, and that the package needs a 2026-07-28 client ([#32](https://github.com/arkwarden-io/arkwarden-mcp/issues/32)) ([b2ec264](https://github.com/arkwarden-io/arkwarden-mcp/commit/b2ec264a4aebb5a8d7b495850e9d2ba8c45d1ae09715ec9a0cec050270bfcf8d))
* spell ArkWarden with a capital W in the example environment file ([#35](https://github.com/arkwarden-io/arkwarden-mcp/issues/35)) ([3115d3f](https://github.com/arkwarden-io/arkwarden-mcp/commit/3115d3f2a573c56d5b34c37882fa18ec390678faad164cd51b3bd58f3dc40363))

## [0.2.0](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.1.4...v0.2.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **tools:** confirm remediation dispatches with the user, cap string bundles and refuse non-finite numbers ([#28](https://github.com/arkwarden-io/arkwarden-mcp/issues/28))

### Bug Fixes

* **tools:** confirm remediation dispatches with the user, cap string bundles and refuse non-finite numbers ([#28](https://github.com/arkwarden-io/arkwarden-mcp/issues/28)) ([234e9a4](https://github.com/arkwarden-io/arkwarden-mcp/commit/234e9a41a01941ae57e15e9dc39c655ae7d973b62ffdc4b53f1db2a007568fe3))
* verify object bundles without dropping __proto__, bound verification and request bodies, page findings, and release on shipped dependency bumps ([#23](https://github.com/arkwarden-io/arkwarden-mcp/issues/23)) ([0a3bf33](https://github.com/arkwarden-io/arkwarden-mcp/commit/0a3bf33b51d024e8b90c596054edd31f1a5fff4a532e513476f1ba4001040313))


### Documentation

* **security:** add the emergency-release flow and the severity-keyed fix targets ([#30](https://github.com/arkwarden-io/arkwarden-mcp/issues/30)) ([839bc7b](https://github.com/arkwarden-io/arkwarden-mcp/commit/839bc7bd4d469e4ddfd4c9c78cab3bbb86cfe70a6bbe53fd3e1f9d0e20952997))

## [0.1.4](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.1.3...v0.1.4) (2026-12-07)


### Documentation

* add a trade marks section to the README ([#21](https://github.com/arkwarden-io/arkwarden-mcp/issues/21)) ([4cce26b](https://github.com/arkwarden-io/arkwarden-mcp/commit/4cce26b747076923241af6f7fdedc8a4d4f1a2f4dda85143782ebb375562ed16))

## [0.1.3](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.1.2...v0.1.3) (2026-12-06)


### Bug Fixes

* confine bundle verification to a real root, keep legitimate emoji and RTL text, flag cut results ([#19](https://github.com/arkwarden-io/arkwarden-mcp/issues/19)) ([455f0f8](https://github.com/arkwarden-io/arkwarden-mcp/commit/455f0f84d68396b8cea490f3ed3b708e8a213913976f055451ccfeca32f10d9b))

## [0.1.2](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.1.1...v0.1.2) (2026-12-06)


### Documentation

* say that releases carry build provenance and that infraweaver-mcp is about to be deprecated ([#17](https://github.com/arkwarden-io/arkwarden-mcp/issues/17)) ([ad49fb6](https://github.com/arkwarden-io/arkwarden-mcp/commit/ad49fb60c8b37f40eb775491d7cd7f2b6accd9cd730a44a55cbfa38b38b9cfc5))

## [0.1.1](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.1.0...v0.1.1) (2026-12-05)


### Features

* add server.json and mcpName for listing in the official MCP registry ([#8](https://github.com/arkwarden-io/arkwarden-mcp/issues/8)) ([b87f0e5](https://github.com/arkwarden-io/arkwarden-mcp/commit/b87f0e57deb5028b2067fba249ba59d90fac2fae26f6d06bd1d869e398784269))
* **brand:** write the product name as ArkWarden in all text ([#13](https://github.com/arkwarden-io/arkwarden-mcp/issues/13)) ([05dec2c](https://github.com/arkwarden-io/arkwarden-mcp/commit/05dec2cca35fd6f0a98ea7d217308640959181a11ac799db075a60c62c9132fe))


### Bug Fixes

* **http:** free the in-flight slot of a caller that hangs up during the token check, and count addresses by /64 ([#12](https://github.com/arkwarden-io/arkwarden-mcp/issues/12)) ([13b8f07](https://github.com/arkwarden-io/arkwarden-mcp/commit/13b8f07889cd92850f86f3d481cbea51840903be542532b2831206d11a055004))
* **http:** validate Host and Origin, cap in-flight requests and strip hidden text from tool output ([#11](https://github.com/arkwarden-io/arkwarden-mcp/issues/11)) ([16cafc9](https://github.com/arkwarden-io/arkwarden-mcp/commit/16cafc9ed0dbf16770f2d6f3afcb39e72d56e0b0cb0e5c3da734c768cbae305a))


### Documentation

* add the contributing guide, code of conduct and PR template ([#7](https://github.com/arkwarden-io/arkwarden-mcp/issues/7)) ([a3b271d](https://github.com/arkwarden-io/arkwarden-mcp/commit/a3b271d90c2058e1e3232d0eeefdaf313ff025db2afd562f4d28199c312b29cf))

## [0.1.0](https://github.com/arkwarden-io/arkwarden-mcp/compare/v0.1.0...v0.1.0) (2026-12-04)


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

## Changelog
