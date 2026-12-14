
# Hybrid Identity Security & Threat Detection Lab (Active Directory, Keycloak SSO & Splunk)


## What This Project Is About

Today, attackers rarely break through firewalls. Instead, they log in using stolen passwords or weak login settings. In this lab, I built a realistic company login setup from scratch to understand how modern Single Sign-On (SSO) systems work, how attackers try to abuse them, and how a SOC Analyst investigates and stops those attacks.
I connected an on-premises Windows Active Directory server to Keycloak (an open-source Identity Provider similar to Okta or Microsoft Entra ID) so employees can log into Grafana with one corporate account. Then, I forwarded all login and admin activity logs into Splunk, simulated two real-world identity attacks from Kali Linux, ran Splunk search queries to investigate the logs, and locked down the environment.


## How the Lab Is Set Up

• Company User Directory: Windows Server Active Directory (cyberdome80.local | 192.168.10.8) holding our test employees (alice.muller, bob.schmidt, charlie.admin) and a read-only sync account (svc_keycloak).
• Central Login Portal (SSO): Keycloak (192.168.10.10:8080) running in Docker, synced with Active Directory via LDAP so employees use their regular Windows password.
• Company Application: Grafana (192.168.10.10:3000) connected to Keycloak using OpenID Connect (OIDC) so users sign in with one click (CyberdomeSSO).
• Security Monitoring (SIEM): Splunk Enterprise (192.168.10.10:8000) collecting live login and admin logs from Keycloak into a dedicated keycloak_iam index.
• Attacker Machine: Kali Linux (192.168.10.250) used to test how an attacker probes and abuses SSO login endpoints.


![How the Pipeline Works](00-architecture-diagram.drawio.png)


## Step 1: Building the Login Pipeline and Collecting Logs


### 1. Syncing Active Directory Users to Keycloak

I created a separate folder called SSO_Lab in Windows Active Directory and linked it to Keycloak using a read-only sync account (svc_keycloak). This lets Keycloak check employee passwords directly against Active Directory without saving duplicate copies.

![Active Directory Structure](01-ad-structure.png)

![Keycloak AD User Sync](02-keycloak-ad-sync.png)

### 2. Setting Up One-Click Login (SSO) for Grafana

I registered Grafana as a trusted application inside Keycloak and tested the full login flow. When alice.muller clicks Sign in with CyberdomeSSO on Grafana, Keycloak verifies her Active Directory credentials and logs her straight in.

![Grafana OIDC SSO Login](03-sso-login-success.png)

### 3. Sending Security Logs to Splunk

Next, I turned on User Events (tracking every login success and failure) and Admin Events (tracking any changes made by administrators) inside Keycloak. I streamed those logs out of Docker into /var/log/keycloak-events.log and connected the file to Splunk so I could monitor everything from one dashboard.

![Splunk Keycloak Telemetry](04-splunk-keycloak-logs.png)


## Step 2: Simulating Attacks and Investigating Logs in Splunk


### Attack 1: Password Spraying Against the SSO Portal (MITRE ATT&CK T1110.003)

• What Happened: Companies sometimes leave legacy Direct Access login endpoints enabled for older mobile apps. From Kali Linux (192.168.10.250), I ran a curl loop that tested one common password (Winter2026!) across all four employee accounts at once. Testing one password across many accounts helps attackers avoid triggering standard account lockouts.
• What I Found in the Logs: Looking at the logs, all four employee accounts were hit with failed login errors (LOGIN_ERROR) from 192.168.10.250 within 0.225 seconds. A human cannot type four usernames and passwords in under a quarter of a second, confirming an automated script.

![Password Spray Attack](05-password-spray-attack.png)

![Keycloak Attack Telemetry](06-keycloak-attack-telemetry.png)

![User Events Spray](06a-user-events-spray.png)

![Splunk Raw Spray Events](04a-splunk-raw-spray-events.png)


```
index="keycloak_iam" type="LOGIN_ERROR" error="invalid_user_credentials" ipAddress="192.168.10.250"
| stats dc(username) as targeted_accounts, values(username) as targeted_users by ipAddress, clientId
```

![Splunk Password Spray Detection Table](04b-splunk-spray-detection.png)


### Attack 2: Planting a Fake Backdoor App (MITRE ATT&CK T1098.003)

• What Happened: When attackers steal an admin account, they often register a fake, harmless-looking app inside the SSO system so they can keep accessing company data even if the admin later changes their password. I simulated this by creating an unauthorized app called Shadow-Data-Sync with background service permissions.
• What I Found in the Logs: By checking Keycloak's Admin Events, I spotted the exact CREATE CLIENT record for Shadow-Data-Sync and traced the user ID (d3d9fa77-0e25-4e95-9cd0-e16690cd9e2e) back to the compromised administrator account.

![Keycloak Admin Events Persistence](06b-admin-events-persistence.png)


## Step 3: Incident Containment and Cleanup

Once I confirmed both attacks in the logs, I locked down the environment just like a real SOC incident response:
1. Kicked Out the Attacker: Clicked Sign out all sessions on the compromised admin account (d3d9fa77-0e25-4e95-9cd0-e16690cd9e2e) to immediately kill any active login tokens.
2. Removed the Backdoor: Deleted the unauthorized Shadow-Data-Sync application from Keycloak.
3. Closed the Security Gap: Turned off Direct Access Grants on mobile-portal-public so attackers can no longer send automated password-spraying requests directly to the API.
4. Blocked the Attacker's IP: Added an iptables firewall rule on the Ubuntu server to drop all traffic coming from Kali Linux (192.168.10.250), simulating a perimeter firewall block.

![SOC Containment Firewall Rule](07-soc-containment-remediation.png)



## Key Takeaways and Conclusion

Building and defending this lab reinforced a critical reality in modern security operations: attackers do not need to break through network firewalls if weak identity configurations let them walk straight through the front door.

• Visibility Across Identity Layers: Connecting Active Directory, Keycloak SSO, and Splunk showed how important it is to monitor both user login events and administrator configuration changes in one central place.

• Spotting Automated Behavior: Seeing four failed logins happen within 0.225 seconds proved how sub-second timing analysis separates real user typos from automated password-spraying scripts.

• Defense in Depth: Stopping an identity attack requires more than just blocking an IP address. Complete containment means killing active attacker sessions, removing unauthorized app persistence, and closing legacy authentication flows like Direct Access Grants.
