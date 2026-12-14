Hybrid Identity Security & Threat Detection Lab (Active Directory, Keycloak SSO & Splunk)


What This Project Is About

Today, attackers rarely break through firewalls—they simply log in using stolen passwords or weak login settings. In this lab, I built a realistic company login setup from scratch to see how modern Single Sign-On (SSO) systems work, how attackers try to break into them, and how a SOC Analyst spots and stops those attacks.
I connected an on-premises Windows Active Directory server to Keycloak (an open-source Identity Provider similar to Okta or Microsoft Entra ID) so employees can log into Grafana with one corporate account. Then, I sent all login and admin activity logs into Splunk, launched two real-world identity attacks from Kali Linux, wrote Splunk detection rules to catch them, and locked down the environment.

How the Lab Is Set Up

• Company User Directory: Windows Server Active Directory (cyberdome80.local | 192.168.10.8) holding our test employees (alice.muller, bob.schmidt, charlie.admin) and a read-only sync account (svc_keycloak).
• Central Login Portal (SSO): Keycloak (192.168.10.10:8080) running in Docker, synced with Active Directory via LDAP so employees use their regular Windows password.
• Company Application: Grafana (192.168.10.10:3000) connected to Keycloak using OpenID Connect (OIDC) so users sign in with one click (CyberdomeSSO).
• Security Monitoring (SIEM): Splunk Enterprise (192.168.10.10:8000) collecting live login and admin logs from Keycloak into a dedicated keycloak_iam index.
• Attacker Machine: Kali Linux (192.168.10.250) used to test how an attacker probes and abuses SSO login endpoints.

Step 1: Building the Login Pipeline & Collecting Logs


1. Syncing Active Directory Users to Keycloak

I created a dedicated Organizational Unit (SSO_Lab) in Windows Active Directory and connected it to Keycloak using a read-only service account (svc_keycloak). This allows Keycloak to verify employee passwords directly against Active Directory without storing duplicate passwords.


2. Setting Up One-Click Login (SSO) for Grafana

I registered Grafana as a trusted application inside Keycloak and tested the full login flow. When alice.muller clicks "Sign in with CyberdomeSSO" on Grafana, Keycloak verifies her Active Directory credentials and logs her straight in.

3. Sending Security Logs to Splunk

Next, I turned on User Events (tracking every login success and failure) and Admin Events (tracking any changes made by administrators) inside Keycloak. I streamed those logs out of Docker into /var/log/keycloak-events.log and connected the file to Splunk so I could monitor everything from one dashboard.

Step 2: Simulating Attacks & Catching Them in Splunk


Attack 1: Password Spraying Against the SSO Portal (MITRE ATT&CK T1110.003)

• What Happened: Companies sometimes leave legacy "Direct Access" login endpoints open for older mobile apps. From Kali Linux (192.168.10.250), I ran a script that tried one common password (Winter2026!) across all four employee accounts at once. Trying one password across many accounts lets attackers avoid triggering standard account lockouts.
• What I Found in the Logs: Looking at the logs, all four employee accounts were hit with failed login errors (LOGIN_ERROR) from 192.168.10.250 within 0.225 seconds. A human cannot type four usernames and passwords in under a quarter of a second—confirming an automated script.



• Splunk Alert Query:
spl
index="keycloak_iam" type="LOGIN_ERROR" error="invalid_user_credentials" ipAddress="192.168.10.250"
| stats dc(username) as targeted_accounts, values(username) as targeted_users by ipAddress, clientId
Use code with caution.

Attack 2: Planting a Fake Backdoor App (MITRE ATT&CK T1098.003)

• What Happened: When attackers steal an admin account, they often register a fake, harmless-looking app inside the SSO system so they can keep accessing company data even if the admin later changes their password. I simulated this by creating an unauthorized app called Shadow-Data-Sync with background service permissions.
• What I Found in the Logs: By checking Keycloak's Admin Events, I spotted the exact CREATE CLIENT record for Shadow-Data-Sync and traced the user ID (d3d9fa77-0e25-4e95-9cd0-e16690cd9e2e) back to the compromised administrator account.
• Splunk Alert Query:
spl
index="keycloak_iam" operationType="CREATE" resourceType="CLIENT"
| table _time, ipAddress, representation
Use code with caution.

Step 3: Incident Containment & Cleanup

Once I confirmed both attacks in the logs, I locked down the environment just like a real SOC incident response:
1. Kicked Out the Attacker: Clicked Sign out all sessions on the compromised admin account (d3d9fa77-...) to immediately kill any active login tokens.
2. Removed the Backdoor: Deleted the unauthorized Shadow-Data-Sync application from Keycloak.
3. Closed the Security Gap: Turned off Direct Access Grants on mobile-portal-public so attackers can no longer send automated password-spraying requests directly to the API.
4. Blocked the Attacker's IP: Added an iptables firewall rule on the Ubuntu server to drop all traffic coming from Kali Linux (192.168.10.250), simulating a perimeter firewall block.
