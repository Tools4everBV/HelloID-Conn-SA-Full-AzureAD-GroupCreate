# Change Log

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-14

This is a major release that aligns the form with the other Microsoft Entra ID delegated forms: certificate-based authentication, the current naming convention and code style. It contains breaking changes that require reconfiguration of global variables and App Registration settings.

### Added

* Added GitHub Actions workflows for changelog verification and release creation
* Added certificate-based authentication functions (`Get-MSEntraCertificate` and `Get-MSEntraAccessToken`)
* Added error handling with the `Resolve-MicrosoftGraphAPIError` function and audit logging of failed actions
* Added validation data sources:
  * `entra-id-group-create | EntraID-Check-Group-DisplayName-Unique`
  * `entra-id-group-create | EntraID-Check-Group-MailNickname-Unique`

### Changed

* BREAKING: Replaced client secret authentication with certificate-based authentication
* BREAKING: Updated global variable names:
  * Old: `AADtenantID` → New: `EntraIdTenantId`
  * Old: `AADAppId` → New: `EntraIdAppId`
  * Old: `AADAppSecret` → New: `EntraIdCertificateBase64String` and `EntraIdCertificatePassword`
* BREAKING: Renamed the form, delegated form and task from "Azure AD Group - Create" to "Entra ID Group - Create"
* BREAKING: Renamed the user data source to `entra-id-group-create | EntraID-Get-Enabled-Users` and limited it to enabled users
* Replaced the generated naming grid with input fields for display name, description and mail nickname, each validated on uniqueness
* Replaced the owners and members multiselect fields with multiselect grids (Display Name, User Principal Name, Mail); at least one owner is required
* Moved the task from the HelloID agent to the cloud
* Removed TLS 1.0 and 1.1; only TLS 1.2 is enabled
* Updated all scripts to the current code style

### Removed

* Removed the data source `Azure-AD-Group-Create-check-names`, including its hard-coded mail domain and `M365-` prefix
* Removed the duplicate data source `Azure-AD-Group-Create-generate-table-Users`

### Fixed

* Fixed adding owners and members: the task used the `id` of the selection while the form only returned the user principal name, so the bind URL was empty
* Fixed errors in the naming data source being hidden (written with `Write-Verbose`)

## [1.0.0]

### Added

* Initial release of HelloID-Conn-SA-Full-AzureAD-GroupCreate
