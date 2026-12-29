# HelloID-Conn-Prov-Target-TripleEye

> [!IMPORTANT]
> This repository contains the connector and configuration code only. The implementer is responsible to acquire the connection details such as username, password, certificate, etc. You might even need to sign a contract or agreement with the supplier before implementing this connector. Please contact the client's application manager to coordinate the connector requirements.

<p align="center">
  <img src="https://www.triple-eye.nl/resources/img/social.jpg">
</p>

## Table of contents

- [HelloID-Conn-Prov-Target-TripleEye](#helloid-conn-prov-target-tripleeye)
  - [Table of contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Supported features](#supported-features)
  - [Getting started](#getting-started)
    - [HelloID Icon URL](#helloid-icon-url)
    - [Requirements](#requirements)
    - [Connection settings](#connection-settings)
    - [Correlation configuration](#correlation-configuration)
    - [Field mapping](#field-mapping)
    - [Account Reference](#account-reference)
  - [Remarks](#remarks)
    - [Invitation Code](#invitation-code)
    - [Registration URL](#registration-url)
    - [Allow External Management](#allow-external-management)
    - [Body Signature](#body-signature)
    - [Correlation Based on Email Address](#correlation-based-on-email-address)
    - [Name property](#name-property)
    - [Import Permissions](#import-permissions)
  - [Development resources](#development-resources)
    - [API endpoints](#api-endpoints)
    - [API documentation](#api-documentation)
  - [Getting help](#getting-help)
  - [HelloID docs](#helloid-docs)

## Introduction

_HelloID-Conn-Prov-Target-TripleEye_ is a _target_ connector. _TripleEye_ provides a set of REST APIs that allow you to programmatically interact with its data.

## Supported features

The following features are available:

| Feature                                   | Supported | Actions                                 | Remarks |
| ----------------------------------------- | --------- | --------------------------------------- | ------- |
| **Account Lifecycle**                     | ✅         | Create, Update, Enable, Disable, Delete |         |
| **Permissions AccessGroups**              | ✅         | Retrieve, Grant, Revoke                 | Static  |
| **Permissions Departments**               | ✅         | Retrieve, Grant, Revoke                 | Static  |
| **Resources**                             | ❌         | -                                       |         |
| **Entitlement Import: Accounts**          | ✅         | -                                       |         |
| **Entitlement Import: Permissions**       | ✅         | -                                       |         |
| **Governance Reconciliation Resolutions** | ✅         | -                                       |         |

## Getting started

### HelloID Icon URL
URL of the icon used for the HelloID Provisioning target system.
```
https://raw.githubusercontent.com/Tools4everBV/HelloID-Conn-Prov-Target-TripleEye/refs/heads/main/Icon.png
```

### Requirements

- **Credentials**:<br>
  The HookId, Token and SignatureCode listed in the [Connection settings](#connection-settings) must be provided by TripleEye.
- **Allow External Management**:<br>
  Existing accounts and permissions that must be managed by HelloID need "Allow external management" enabled. See [Allow External Management](#allow-external-management).

### Connection settings

The following settings are required to connect to the API.

| Setting       | Description                             | Mandatory |
| ------------- | --------------------------------------- | --------- |
| HookId        | The HookId to connect to the API        | Yes       |
| Token         | The Token to connect to the API         | Yes       |
| SignatureCode | The SignatureCode to connect to the API | Yes       |
| BaseUrl       | The URL to the API                      | Yes       |

### Correlation configuration

The correlation configuration is used to specify which properties will be used to match an existing account within _TripleEye_ to a person in _HelloID_.

| Setting                   | Value                                           |
| ------------------------- | ----------------------------------------------- |
| Enable correlation        | `True`                                          |
| Person correlation field  | `Person.Accounts.MicrosoftActiveDirectory.mail` |
| Account correlation field | `email`                                         |

> [!TIP]
> _For more information on correlation, please refer to our correlation [documentation](https://docs.helloid.com/en/provisioning/target-systems/powershell-v2-target-systems/correlation.html) pages_.

### Field mapping

The field mapping can be imported by using the _fieldMapping.json_ file.

The fields `id` and `registrationURL` have mapping mode `None`. They are not sent to _TripleEye_, but are filled by the create script and returned to HelloID.

### Account Reference

The account reference is populated with the property `id` property from _TripleEye_.

## Remarks

### Invitation Code
- **Not managed by the connector**: The connector does not manage invitation codes. TripleEye creates an invitation when the account is created. The new employee needs the invitation to access the organization in the Toegang app (English: Entry) on their phone.

### Registration URL
- **Returned on create only**: When a new account is created, the create script returns the registration link to HelloID in the field `registrationURL`. The link is built from the `invitationId` and `email` in the response:<br>
  `https://simplex-online.nl/app.html?invId=<invitationId>&email=<email>&emp=1`<br>
  The field is not filled when an existing account is correlated.
- **Notification**: An example notification (NL and EN) to send this link to the new employee is available in [assets](assets/README.md).

### Allow External Management
- **Required for existing resources**: Existing accounts or permissions that are required to be managed by HelloID must have "Allow external management" enabled; otherwise, the API cannot modify or access the resource.

### Body Signature
- **Signature per request**: A signature is used to authenticate the request body, ensuring its integrity. Therefore, each web call requires a unique signature calculation. The current connector already handles this, but keep it in mind when adjusting the code.

### Correlation Based on Email Address
- **Email Address Correlation**: The connector relies on email addresses to correlate and match records between systems. Ensure that email addresses are accurately maintained and consistent across systems to avoid issues with data synchronization and matching.

### Name property
- **Maximum 50 characters**: The `name` property can only be 50 characters long. Characters beyond the 50th will be ignored. In the field mapping, there is a complex mapping that uses a Substring function to select only the first 50 characters. This is done to avoid continuous differences during update actions.

### Import Permissions
- **No user IDs in permissions**: The user IDs are not included when fetching permissions. Because of this, the import scripts for permissions first fetch all permissions, then fetch all users (with paging) and retrieve the active permissions for each user individually. The account references are then combined per permission.

## Development resources

### API endpoints

The following endpoints are used by the connector

| Endpoint                                    | HTTP Method | Description                              |
| ------------------------------------------- | ----------- | ---------------------------------------- |
| /organisation/employees/findOne             | GET         | Retrieve (single) user information       |
| /organisation/employees                     | GET         | Retrieve all users (import)              |
| /organisation/employees                     | POST, PUT   | Create and update account information    |
| /organisation/employees/{id}                | DELETE      | Delete user account                      |
| /organisation/employees/{id}/getPermissions | GET         | Retrieve permission information for user |
| /organisation/accessGroups                  | GET         | Retrieve access group information        |
| /organisation/linkAccessGroupEmployee       | PUT         | Grant access group membership            |
| /organisation/unlinkAccessGroupEmployee     | PUT         | Revoke access group membership           |
| /organisation/departments                   | GET         | Retrieve department information          |
| /organisation/linkDepartmentEmployee        | PUT         | Grant department membership              |
| /organisation/unlinkDepartmentEmployee      | PUT         | Revoke department membership             |

### API documentation

> [!NOTE]
> No public API documentation is available.

## Getting help

> [!TIP]
> _For more information on how to configure a HelloID PowerShell connector, please refer to our [documentation](https://docs.helloid.com/en/provisioning/target-systems/powershell-v2-target-systems.html) pages_.

## HelloID docs

The official HelloID documentation can be found at: https://docs.helloid.com/
