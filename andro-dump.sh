#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="android_audit"
mkdir -p "$OUT_DIR"

# Sprawdzenie połączenia ADB
if ! adb get-state >/dev/null 2>&1; then
  echo "Błąd: brak autoryzowanego urządzenia ADB. Sprawdź 'adb devices'." >&2
  exit 1
fi

# Pobranie wyłącznie numerycznych ID profili (bez nazw użytkowników)
USER_IDS=$(adb shell pm list users | sed -nE 's/.*UserInfo\{([0-9]+):.*/\1/p')
echo "Znalezione ID profili: $USER_IDS" | tee "$OUT_DIR/users_ids.txt"

for uid in $USER_IDS; do
  # Pakiety firm trzecich (zainstalowane przez użytkownika)
  adb shell pm list packages -3 --user "$uid" | tr -d '\r' | sort \
    > "$OUT_DIR/packages_u${uid}_3rdparty.txt"

  # Pakiety wyłączone / zamrożone (np. w Shelter)
  adb shell pm list packages -d --user "$uid" | tr -d '\r' | sort \
    > "$OUT_DIR/packages_u${uid}_disabled.txt"

  # Wszystkie pakiety łącznie z odinstalowanymi, które zostawiły dane
  adb shell pm list packages -u --user "$uid" | tr -d '\r' | sort \
    > "$OUT_DIR/packages_u${uid}_all_uninstalled.txt"
done

# Wyłącznie nazwy aktywnych usług w tle (bez zrzutu pamięci, URI i danych osobowych)
adb shell dumpsys activity services \
  | tr -d '\r' \
  | grep -E 'ServiceRecord\{' \
  | sed -E 's/.* (u[0-9]+ [^}]+)\}.*/\1/' \
  | sort -u \
  > "$OUT_DIR/running_services.txt"

echo "Gotowe. Pliki zapisane w: $OUT_DIR/"
