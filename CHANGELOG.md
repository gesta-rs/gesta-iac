# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## 0.5.0-alpha.1

### Changed

- Separate durable resource identity from typed, project-qualified addresses. Provider code that used a named `StageId` now uses `StageAddress`.
- Register stages, reserve ownership and publish pinned revisions. A successor can resume an interrupted deployment from the journal.
- Use fresh, isolated stores for this prerelease. The registry format does not upgrade existing state. Keep production deployments on 0.4.1.

## [0.4.1](https://github.com/gesta-rs/gesta-iac/compare/v0.4.0...v0.4.1) - 2026-12-26

### Other

- Check provider safeguards before planning and applying operations

## [0.4.0](https://github.com/gesta-rs/gesta-iac/compare/v0.3.1...v0.4.0) - 2026-12-26

### Other

- Register state backends independently of resource providers

## [0.3.1](https://github.com/gesta-rs/gesta-iac/compare/v0.3.0...v0.3.1) - 2026-12-25

### Other

- Extract gesta-iac 0.3.0 from Gesta
