# Create Account – Registration Link to Employee

## Description

This notification is sent to the new employee when a TripleEye account is created. The email contains the registration link (`registrationURL`) to add the registration code to the Toegang app (English: Entry app), so the employee automatically receives keys for the doors of the organization.

The `registrationURL` is filled by the create script and is only available when a new account is created (not on correlation). See [Invitation Code](../README.md#invitation-code).

## Configuration

### Event
- **Create** - When an account is created

### From
- `no-reply@helloid.com` or a custom domain
- See [Configure a custom 'from' address for emails](https://docs.helloid.com/en/set-up-helloid.html#configure-a-custom--from--address-for-emails) for more information

### To
- The new employee
- Variable: `{{ Person.Accounts.MicrosoftActiveDirectory.mail || Person.Contact.Business.Email || "fallbackemailadres@domain.com" }}`
- **Note:** Update `fallbackemailadres@domain.com` to a valid email address for your organization
- For more information about variables, see [Notifications variable reference](https://docs.helloid.com/en/provisioning/notifications--provisioning-/notifications-variable-reference--provisioning-.html)

### Subject
- NL: `Registratiecode Toegang app – {{person.displayName}}`
- EN: `Registration code Entry app – {{person.displayName}}`

## Usage

### Create Notification

1. Open **Notification Configuration** in HelloID Provisioning
2. Click **Create New Notification**
3. Fill in the following fields:
   - **Name**: Give the notification a recognizable name (e.g., "Create - TripleEye Registration Link to Employee")
   - **Event**: Select **Create**
   - **Target System**: Select the TripleEye target system
   - **Notification System**: Leave as **Email** (default)

### Import Template

4. Go to the **Message** tab
5. Click the **Import MJML** icon (download icon) in the toolbar on the right
6. Open one of the template files from this folder and copy the full content:
   - [template_nl.mjml](template_nl.mjml) - Dutch version
   - [template_en.mjml](template_en.mjml) - English version
7. Paste the MJML code into the import screen
8. Replace the placeholders in the code:
   - `https://customer.helloid.com` with your own HelloID portal URL
   - `[Organisatienaam]` / `[OrganizationName]` with the name of the organization
9. Click **Import**

### Configure Settings

10. Go to the **Configuration** tab
11. Fill in the fields as described in the **Configuration** section above:
    - **Subject**
    - **From** (From address)
    - **To** (Recipient)
12. Configure CC and/or BCC if desired

### Finalize

13. Review the **Message** tab again and adjust the content if needed
14. Make sure the field `registrationURL` in the field mapping has **Use in notifications** enabled
15. Click **Save**
