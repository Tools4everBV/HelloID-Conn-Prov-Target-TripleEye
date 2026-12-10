# Change Log

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com), and this project adheres to [Semantic Versioning](https://semver.org).

## [1.2.0] - 10-12-2026

### Added

- Field `registrationURL` (mapping mode `None`) to the field mapping. The create script fills it with the registration link based on the `invitationId` and `email` of the new account.
- Field `id` (mapping mode `None`) to the field mapping, used as AccountReference.
- Example notification (NL and EN) to send the registration link to the new employee in the `assets` folder.

### Changed

- Create and update only return mapped fields to `$outputContext.Data`, based on the account in TripleEye (including on correlate and when there are no changes).
- Update compares case-sensitive and ignores properties that are empty on both sides.
- Update dry run now logs which account properties will be updated.
- Log messages of the permission import scripts now mention access group or department instead of group.
- README rewritten to the structure of the target template.
- Access group permission import now uses the same setup as the department import, including paging.
- GitHub workflows updated to the target template (calling the central Tools4everBV workflows).

### Fixed

- Account import and department permission import skipped the first 250 accounts (paging started at 250 instead of 0).

### Removed

- `Description` and `DisplayName` from the permission objects in the permission import scripts.
- GitHub issue templates.

## [1.1.2] - 14-11-2025

### Fixed

- Added paging for both account and permission import due to the fact that only 250 objects where imported.
  - Note that the import for permission / departments has not been tested.

### Added
- Import account script
- Import permission scripts

## [1.1.1] - 24-10-2025

### Added
- Import account script
- Import permission scripts

## [1.0.1] - 01-07-2025

### Added
- `startStamp` and `endStamp` to enable and disable action

### Changed
- Fixed: Error handling when account is not found.
- `AccessDisabled` property to boolean.

## [1.0.0] - 22-05-2025

This is the first official release of _HelloID-Conn-Prov-Target-TripleEye_. This release is based on template version _v3.0.0_.

### Added

### Changed

### Deprecated

### Removed