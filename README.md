# HelloID-Conn-SA-Full-EntraID-GroupCreate

> [!IMPORTANT]
> This repository contains the connector and configuration code only. The implementer is responsible for acquiring the connection details such as certificate, tenant ID, and application ID. You might need administrator consent and to configure an App Registration in Microsoft Entra ID before implementing this connector. Please contact the client's application owner to coordinate the requirements.

## Description

HelloID-Conn-SA-Full-EntraID-GroupCreate is a delegated form designed for use with HelloID Service Automation (SA). It can be imported into HelloID and customized according to your requirements.

By using this delegated form, you can create a Microsoft Entra ID (formerly Azure AD) group. The following options are available:

1. Choose the group type: Microsoft 365 group or Security group.
2. Enter the display name, description, and mail nickname of the group. The display name and mail nickname are validated on uniqueness in Microsoft Entra ID.
3. Select one or more owners (required) and members (optional) from the enabled users in Microsoft Entra ID.
4. Create the group, with its owners and members, in a single request.

## Getting started

### Requirements

#### App Registration & Certificate Setup

Before implementing this connector, make sure to configure a Microsoft Entra ID App Registration. During the setup process, you'll create a new App Registration in the Entra portal, assign the necessary API permissions, and generate and assign a certificate.

Follow the official Microsoft documentation for creating an App Registration and setting up certificate-based authentication:

* [App-only authentication with certificate](https://learn.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2?view=exchange-ps#set-up-app-only-authentication)

#### HelloID-specific configuration

Once you have completed the Microsoft setup and followed their best practices, configure the following HelloID-specific requirements.

* API Permissions (Application permissions):
  * `Group.ReadWrite.All` - To check existing groups and create the group (`Group.Create` together with `Group.Read.All` is also sufficient)
  * `User.Read.All` - To list the enabled users for the owners and members selection

#### Convert .pfx to base64 string

HelloID requires a base64 string to import the certificate. With the example below, it is possible to create a base64 string:

```powershell
$filePath = 'C:\Cert'
$pfxCertName = 'Cert.pfx'
$pfxPath = "$filePath\$pfxCertName"

$fileContentBytes = [System.IO.File]::ReadAllBytes("$pfxPath")
[System.Convert]::ToBase64String($fileContentBytes) | Set-Content "$filePath\HelloID_Cert_Base64.txt"
```

### Connection settings

The following global variables must be configured in HelloID when importing and configuring the delegated form.

| Variable name | Description | Required |
| ------------- | ----------- | -------- |
| EntraIdTenantId | The unique identifier (ID) of the tenant in Microsoft Entra ID | Yes |
| EntraIdAppId | The unique identifier (ID) of the App Registration in Microsoft Entra ID | Yes |
| EntraIdCertificateBase64String | The Base64-encoded string representation of the app certificate (secret) | Yes |
| EntraIdCertificatePassword | The password associated with the app certificate (secret) | Yes |

### All-in-one PowerShell setup script

The PowerShell script "createform.ps1" contains a complete PowerShell script using the HelloID API to create the complete form including user defined variables, tasks and data sources.

> [!NOTE]
> This script assumes none of the required resources exist within HelloID. The script does not contain versioning or source control.

Please follow the documentation steps on [HelloID Docs](https://docs.helloid.com/hc/en-us/articles/360017556559-Service-automation-GitHub-resources) in order to setup and run the All-in-one PowerShell Script in your own environment.

## Remarks

### Group types

* Microsoft 365 group: created with `groupTypes = Unified`, `mailEnabled = true` and `securityEnabled = false`.
* Security group: created with an empty `groupTypes`, `mailEnabled = false` and `securityEnabled = true`.
* The visibility is set to `Public` in the task (`$visibility`). Change this fixed value if groups must be `Private` by default.

### Mail address

* The mail address of a Microsoft 365 group is assigned by Microsoft Entra ID, based on the mail nickname and the default domain of the tenant. No domain is configured in the form.

### Validation

* Display name: checked against the display names of all groups.
* Mail nickname: checked against the mail nicknames of all groups. Users or contacts with the same alias are not checked; such a clash is returned as an error by Microsoft Graph when the group is created.

### Owners and members

* Only enabled users can be selected. At least one owner is required, because a group created with application permissions otherwise has no owner.
* Owners and members are added in the same request that creates the group (`owners@odata.bind` and `members@odata.bind`). Microsoft Graph supports up to 20 owners and members combined in this request.

### Certificate-Based Authentication

* JWT Token Generation: The connector uses certificate-based authentication to generate JSON Web Tokens (JWT) for secure communication with Microsoft Graph API. The certificate is converted from a base64 string and used to sign the JWT assertion for OAuth2 authentication.

## Development resources

### API endpoints

The following Microsoft Graph API endpoints are used by the connector:

| Endpoint | Method | Description |
| -------- | ------ | ----------- |
| /v1.0/groups | GET | Check whether the display name or mail nickname is in use |
| /v1.0/users | GET | List enabled users for the owners and members selection |
| /v1.0/groups | POST | Create the group with its owners and members |

### API documentation

* [List groups](https://learn.microsoft.com/en-us/graph/api/group-list)
* [List users](https://learn.microsoft.com/en-us/graph/api/user-list)
* [Create group](https://learn.microsoft.com/en-us/graph/api/group-post-groups)

## Getting help

> 💡 Tip: For more information on Delegated Forms, please refer to our [documentation](https://docs.helloid.com/en/service-automation/delegated-forms.html) pages.

## HelloID docs

The official HelloID documentation can be found at: [https://docs.helloid.com/](https://docs.helloid.com/)
