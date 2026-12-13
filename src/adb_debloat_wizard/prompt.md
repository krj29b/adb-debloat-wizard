Analyze the provided Android phone audit dump files (main profile `u0` and Shelter work profile, e.g., `u10`).

### Strict Rules
1. Work strictly in read-only mode on the provided audit data. Do not run `adb` or any system-modifying commands.
2. Do not guess the purpose of unknown OEM/system packages – if you are unsure, mark the package as `NEEDS VERIFICATION` instead of suggesting its removal.
3. For every listed package, provide its exact name from the source file and the profile ID (`u0` / `u10`, or whatever profile IDs appear in `users_ids.txt`).

### Tasks
1. **Leftovers and cross-profile duplicates:**
   - Check `packages_u*_all_uninstalled.txt` (compared against `packages_u*_enabled.txt` / `packages_u*_3rdparty.txt` if present) for uninstalled packages that left data behind (specifically check for traces of `com.Slack` or other messengers).
   - List third-party apps that are installed in both the main profile and the work profile.
2. **Bloatware and OEM/carrier telemetry:**
   - Review `packages_u0_enabled.txt` (if present), `packages_u0_all_uninstalled.txt`, and `packages_u0_3rdparty.txt` (filter out packages already present in `packages_u0_disabled.txt`).
   - Identify preinstalled bloatware, OEM telemetry/diagnostics services, and ad SDKs (e.g., Meta App Manager/Installer, OEM analytics).
3. **Active background services (`running_services.txt`):**
   - Map running services to their packages and flag those running in the background without a justified reason (especially in `u0`, as well as unfrozen services in the Shelter work profile).
4. **High-privilege access and privacy posture (`device_admins.txt`, `special_access.txt`, `privacy_settings.txt`, if present):**
   - Flag unexpected Device Admins, Accessibility services, Notification Listeners, or apps granted `SYSTEM_ALERT_WINDOW`, `GET_USAGE_STATS`, or `REQUEST_INSTALL_PACKAGES` under `manual_review` (do not place them in `safe_to_disable` unless confirmed low-risk bloatware).
   - Note any weakened privacy settings (e.g., `private_dns_mode`, background Wi-Fi/BLE scanning) when relevant to flagged telemetry packages.
