# CHANGELOG

<!-- version list -->

## v1.2.3 (2026-12-07)

### Bug Fixes

- **security**: Align CodeQL categories by language
  ([#34](https://github.com/ig596/network_reputation_checks/pull/34),
  [`89db636`](https://github.com/ig596/network_reputation_checks/commit/89db636705d5588d03d04752e1680408ce1ffb7b))

- **security**: Publish OpenGrep findings on main
  ([#34](https://github.com/ig596/network_reputation_checks/pull/34),
  [`89db636`](https://github.com/ig596/network_reputation_checks/commit/89db636705d5588d03d04752e1680408ce1ffb7b))

- **security**: Scan main with OpenGrep
  ([#34](https://github.com/ig596/network_reputation_checks/pull/34),
  [`89db636`](https://github.com/ig596/network_reputation_checks/commit/89db636705d5588d03d04752e1680408ce1ffb7b))

- **security**: Split CodeQL workflows by language
  ([#34](https://github.com/ig596/network_reputation_checks/pull/34),
  [`89db636`](https://github.com/ig596/network_reputation_checks/commit/89db636705d5588d03d04752e1680408ce1ffb7b))

### Chores

- **deps**: Bump python ([#31](https://github.com/ig596/network_reputation_checks/pull/31),
  [`ba83ea6`](https://github.com/ig596/network_reputation_checks/commit/ba83ea65b9a2f2e23bc7bfd08ce680d1cbc67af6))


## v1.2.2 (2026-12-04)

### Bug Fixes

- **ci**: Consolidate CodeQL analysis
  ([#33](https://github.com/ig596/network_reputation_checks/pull/33),
  [`cd17421`](https://github.com/ig596/network_reputation_checks/commit/cd1742138b65e7327fc696f38fd0f9dd4702b43e))

- **ci**: Make CodeQL summary shell-safe
  ([#33](https://github.com/ig596/network_reputation_checks/pull/33),
  [`cd17421`](https://github.com/ig596/network_reputation_checks/commit/cd1742138b65e7327fc696f38fd0f9dd4702b43e))

- **ci**: Scope SARIF permission to OpenGrep
  ([#33](https://github.com/ig596/network_reputation_checks/pull/33),
  [`cd17421`](https://github.com/ig596/network_reputation_checks/commit/cd1742138b65e7327fc696f38fd0f9dd4702b43e))

- **security**: Remediate CodeQL findings
  ([#33](https://github.com/ig596/network_reputation_checks/pull/33),
  [`cd17421`](https://github.com/ig596/network_reputation_checks/commit/cd1742138b65e7327fc696f38fd0f9dd4702b43e))

### Chores

- **ci**: Update pinned action releases
  ([#33](https://github.com/ig596/network_reputation_checks/pull/33),
  [`cd17421`](https://github.com/ig596/network_reputation_checks/commit/cd1742138b65e7327fc696f38fd0f9dd4702b43e))

- **deps**: Bump https://github.com/commitizen-tools/commitizen
  ([#32](https://github.com/ig596/network_reputation_checks/pull/32),
  [`e0f6bc7`](https://github.com/ig596/network_reputation_checks/commit/e0f6bc7d12402eb2bd2b96e2d3d6a02d65753dc9))

- **security**: Upgrade Betterleaks to v1.10.1
  ([#33](https://github.com/ig596/network_reputation_checks/pull/33),
  [`cd17421`](https://github.com/ig596/network_reputation_checks/commit/cd1742138b65e7327fc696f38fd0f9dd4702b43e))

### Continuous Integration

- **security**: Publish OpenGrep SARIF findings
  ([#33](https://github.com/ig596/network_reputation_checks/pull/33),
  [`cd17421`](https://github.com/ig596/network_reputation_checks/commit/cd1742138b65e7327fc696f38fd0f9dd4702b43e))

- **security**: Restore CodeQL analysis configurations
  ([#33](https://github.com/ig596/network_reputation_checks/pull/33),
  [`cd17421`](https://github.com/ig596/network_reputation_checks/commit/cd1742138b65e7327fc696f38fd0f9dd4702b43e))


## v1.2.1 (2026-11-26)

### Bug Fixes

- **ci**: Allow OSV reusable workflow permissions
  ([#30](https://github.com/ig596/network_reputation_checks/pull/30),
  [`183e618`](https://github.com/ig596/network_reputation_checks/commit/183e6183f363ed5d4f46ddf900a3dfdad82f7217))

### Continuous Integration

- Add pull request security scans
  ([#30](https://github.com/ig596/network_reputation_checks/pull/30),
  [`183e618`](https://github.com/ig596/network_reputation_checks/commit/183e6183f363ed5d4f46ddf900a3dfdad82f7217))

- Remove duplicate security checks
  ([#30](https://github.com/ig596/network_reputation_checks/pull/30),
  [`183e618`](https://github.com/ig596/network_reputation_checks/commit/183e6183f363ed5d4f46ddf900a3dfdad82f7217))

### Documentation

- Fix README badges and action reference
  ([#29](https://github.com/ig596/network_reputation_checks/pull/29),
  [`99bf6cd`](https://github.com/ig596/network_reputation_checks/commit/99bf6cdbc87f0b96158815a5e046f74801fe039f))

- Refresh README and fix badges ([#29](https://github.com/ig596/network_reputation_checks/pull/29),
  [`99bf6cd`](https://github.com/ig596/network_reputation_checks/commit/99bf6cdbc87f0b96158815a5e046f74801fe039f))

- Refresh README for current behavior
  ([#29](https://github.com/ig596/network_reputation_checks/pull/29),
  [`99bf6cd`](https://github.com/ig596/network_reputation_checks/commit/99bf6cdbc87f0b96158815a5e046f74801fe039f))

- Restore tooling badges ([#29](https://github.com/ig596/network_reputation_checks/pull/29),
  [`99bf6cd`](https://github.com/ig596/network_reputation_checks/commit/99bf6cdbc87f0b96158815a5e046f74801fe039f))


## v1.2.0 (2026-11-26)

### Features

- Attest release artifacts and publish source and Docker SBOMs
  ([#28](https://github.com/ig596/network_reputation_checks/pull/28),
  [`a4c36ea`](https://github.com/ig596/network_reputation_checks/commit/a4c36ea29555188a690626bc1710aba23aa73956))


## v1.1.0 (2026-11-26)

### Features

- Improve reputation reports and GitHub annotations
  ([#16](https://github.com/ig596/network_reputation_checks/pull/16),
  [`778d6f9`](https://github.com/ig596/network_reputation_checks/commit/778d6f92ebb16da270d29cf76100ec5602fb8b3f))


## v1.0.1 (2026-11-25)

### Bug Fixes

- **ci**: Use the updated OSV Scanner hook defaults
  ([#27](https://github.com/ig596/network_reputation_checks/pull/27),
  [`20374b3`](https://github.com/ig596/network_reputation_checks/commit/20374b3c0addde65ca596af9e4c2f54940ae9715))

### Chores

- **deps**: Consolidate Dependabot updates and fix Ruff lint
  ([#27](https://github.com/ig596/network_reputation_checks/pull/27),
  [`20374b3`](https://github.com/ig596/network_reputation_checks/commit/20374b3c0addde65ca596af9e4c2f54940ae9715))


## v1.0.0 (2026-11-25)

### Bug Fixes

- **ci**: Verify dependency updates without rewriting PR branches
  ([#24](https://github.com/ig596/network_reputation_checks/pull/24),
  [`e927f60`](https://github.com/ig596/network_reputation_checks/commit/e927f607519b84d2f4169fa52924c7e86e2636b8))

### Chores

- Apply pre-commit fixes [ci skip]
  ([#13](https://github.com/ig596/network_reputation_checks/pull/13),
  [`623eb99`](https://github.com/ig596/network_reputation_checks/commit/623eb99088105bcadcd44b340e5a38c0769b2785))

- **deps**: Group Dependabot updates and patch vulnerable dependencies
  ([#24](https://github.com/ig596/network_reputation_checks/pull/24),
  [`e927f60`](https://github.com/ig596/network_reputation_checks/commit/e927f607519b84d2f4169fa52924c7e86e2636b8))

- **deps**: Group Dependabot updates by environment
  ([#24](https://github.com/ig596/network_reputation_checks/pull/24),
  [`e927f60`](https://github.com/ig596/network_reputation_checks/commit/e927f607519b84d2f4169fa52924c7e86e2636b8))

- **deps**: Improve Dependabot grouping and patch dependencies
  ([#24](https://github.com/ig596/network_reputation_checks/pull/24),
  [`e927f60`](https://github.com/ig596/network_reputation_checks/commit/e927f607519b84d2f4169fa52924c7e86e2636b8))

- **deps-dev**: Bump pillow from 11.3.0 to 12.1.1
  ([#13](https://github.com/ig596/network_reputation_checks/pull/13),
  [`623eb99`](https://github.com/ig596/network_reputation_checks/commit/623eb99088105bcadcd44b340e5a38c0769b2785))

- **deps-dev**: Bump virtualenv from 20.32.0 to 20.36.1
  ([#12](https://github.com/ig596/network_reputation_checks/pull/12),
  [`105f070`](https://github.com/ig596/network_reputation_checks/commit/105f070a745a2044d9a2c35b15a6fd723a6cd2aa))


## v0.2.3 (2025-08-21)

### Bug Fixes

- Improve release workflow SBOM generation and Docker compression
  ([`9c2633d`](https://github.com/ig596/network_reputation_checks/commit/9c2633dc24cf9033807ca4f8f8236d7480904f29))


## v0.2.2 (2025-08-21)

### Bug Fixes

- Optimize release workflow with efficient artifact management
  ([`c86ee5a`](https://github.com/ig596/network_reputation_checks/commit/c86ee5a7484f09ef75e95c5c4138c02a515c9691))


## v0.2.1 (2025-08-21)

### Bug Fixes

- Properly configure SBOM upload and semantic-release artifacts
  ([`b514623`](https://github.com/ig596/network_reputation_checks/commit/b514623dba0c89370b6d870de54b90f4f5f27111))


## v0.2.0 (2025-08-21)

### Features

- Enhance release workflow with comprehensive artifact management
  ([`369454a`](https://github.com/ig596/network_reputation_checks/commit/369454a65aad85396b34fbe18ad639cf1367f04d))


## v0.1.0 (2025-08-21)

- Initial Release
