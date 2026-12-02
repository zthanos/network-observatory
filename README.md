# Network Observatory για Ubuntu

Τοπικό εργαλείο παρακολούθησης δικτύου για Ubuntu. Καταγράφει συνολικό upload/download,
καθυστέρηση και απώλειες προς το άμεσα συνδεδεμένο gateway/satellite και το Internet,
κίνηση ανά εφαρμογή μέσω NetHogs, καθώς και αυτόματα ανιχνευμένα spikes.

Το project είναι local-first: το dashboard ακούει μόνο στο localhost και οι
μετρήσεις αποθηκεύονται σε τοπική SQLite βάση. Το προσωπικό `data/config.json`
και οι βάσεις δεδομένων εξαιρούνται από το Git· το
`data/config.example.json` παρέχει ασφαλές template για νέο installation.

## Γρήγορη εκκίνηση

```bash
sudo python3 run.py
```

Άνοιξε το <http://127.0.0.1:8765>. Η εφαρμογή ακούει μόνο στο localhost.
Το `sudo` χρειάζεται μόνο για να αποδώσει το NetHogs την κίνηση σε συγκεκριμένες
διεργασίες. Χωρίς `sudo` λειτουργούν το συνολικό bandwidth, τα ping και το ιστορικό,
αλλά όχι η πλήρης απόδοση ανά εφαρμογή.

Για δοκιμή του dashboard χωρίς πραγματικές μετρήσεις:

```bash
python3 run.py --demo
```

## Ρύθμιση satellite / router

Στην πρώτη εκκίνηση δημιουργείται το `data/config.json`. Εξ ορισμού το πρόγραμμα
εντοπίζει αυτόματα το default gateway. Αντέγραψε το `data/config.example.json` ή
συμπλήρωσε το παραγόμενο config με τα ονόματα, τις IP και προαιρετικά τα MAC των
δικών σου mesh nodes. Το ARP discovery εμφανίζει μόνο candidates και δεν αναθέτει
αυτόματα IP από μια μη επιβεβαιωμένη συσχέτιση MAC:

```json
{
  "mesh_nodes": [
    {"name": "Living room", "role": "Gateway", "ip": "gateway", "mac": null, "arp_mac": null},
    {"name": "Bedroom", "role": "Satellite", "ip": null, "mac": null, "arp_mac": null},
    {"name": "Office", "role": "Satellite", "ip": null, "mac": null, "arp_mac": null}
  ]
}
```

Μετά κάνε επανεκκίνηση. Το ιστορικό αποθηκεύεται στο `data/network-monitor.db`.

## Τι σημαίνει «προέλευση spike»

Σε κάθε spike αποθηκεύεται στιγμιότυπο των εφαρμογών που μετέφεραν τα περισσότερα
δεδομένα εκείνη τη στιγμή. Αυτό είναι χρονική συσχέτιση και όχι απόδειξη ότι μια
εφαρμογή προκάλεσε αστάθεια. Αποθηκεύονται μόνο ασφαλές application name, PID και
ρυθμοί· command-line arguments αφαιρούνται. Για να δεις κίνηση από **όλες** τις συσκευές του LAN χρειάζεται
παρακολούθηση στο router (SNMP/OpenWrt/UniFi API ή mirror port), επειδή το Ubuntu δεν
μπορεί να δει πακέτα που δεν περνούν από τη δική του κάρτα δικτύου.

## Επιλογές

```bash
python3 run.py --help
python3 -m unittest discover -s tests -v
```

Οι βασικές παράμετροι (διάστημα δειγματοληψίας, κατώφλι spike, retention και θύρα)
βρίσκονται στο `data/config.json`.

## Ιστορική ανάλυση και classification

Η καρτέλα **Ιστορική ανάλυση** συνοψίζει 7, 10 ή 14 ημέρες: ημερήσια GB,
ώρες αιχμής, latency, packet loss, spikes και εφαρμογές. Το `RULE MODEL v1`
ταξινομεί συμβάντα σε πιθανό mesh/LAN, ISP, bufferbloat, γενική διακοπή ή
κίνηση εφαρμογής και εμφανίζει πάντα evidence και confidence. Είναι ερμηνεύσιμο
πρώτο στάδιο· anomaly detection ή supervised ML έχει νόημα αφού συγκεντρωθούν
περισσότερες εβδομάδες και επιβεβαιωμένα labels.

Οι προαιρετικές τοπικές αναλύσεις Ollama διατηρούνται στο ίδιο SQLite audit trail
μαζί με το ακριβές evidence packet, το μοντέλο και την prompt version. Η σελίδα
**Ιστορικό AI** επιτρέπει επιλογή δύο επιτυχημένων runs και συγκρίνει τα πραγματικά
measurements, τα sample populations και τις rule-engine classifications. Δεν
αντιμετωπίζει αλλαγές στη διατύπωση του LLM ως αλλαγές στην κατάσταση του δικτύου
και επισημαίνει όταν τα χρονικά παράθυρα επικαλύπτονται.

## Phase 2: fault isolation

Μετά την επανεκκίνηση, το πρόγραμμα κάνει ανεξάρτητα probes προς τα configured
mesh nodes, το προαιρετικό upstream router, το `1.1.1.1` και το `8.8.8.8`.
Στο live view φαίνεται ποιο ακριβώς hop παρουσιάζει timeout ή υψηλό
latency. Στην ιστορική ανάλυση εμφανίζονται P50/P95/P99, jitter, packet loss,
availability και ομαδοποιημένα incidents με χρόνο έναρξης, recovery, evidence και
confidence.

Οι στόχοι και τα thresholds βρίσκονται στο `probe_targets` του
`data/config.json`. Τιμές `mesh:Office`/`mesh:Bedroom` χρησιμοποιούν αυτόματα την IP
που βρέθηκε από το MAC. Αν ένας κόμβος δεν έχει βρεθεί, καταγράφεται ως
`unconfigured` και δεν προσμετράται ψευδώς στο packet loss.

## RF sensor

Το Wi‑Fi interface που ορίζεται στο config χρησιμοποιείται ανά δύο λεπτά για
παθητική σάρωση του RF περιβάλλοντος. Στο live dashboard εμφανίζονται RSSI, κανάλι, πλάτος
καναλιού και BSSID για Office, Bedroom και Living room, ενώ η ιστορική προβολή
δείχνει τελευταίο, μέσο και χειρότερο RSSI. Οι μετρήσεις αποθηκεύονται στο ίδιο
SQLite αρχείο και διατηρούνται για όσες ημέρες ορίζει το `retention_days`.

Κάθε BSSID και band αποθηκεύεται ως ανεξάρτητη παρατήρηση. Οι ρητές αντιστοιχίσεις
του `rf_bssid_mappings` εμφανίζονται ως `configured`, οι συσχετίσεις από μοτίβο MAC
ως `inferred` και τα υπόλοιπα ως `unverified`. Hidden SSID δεν θεωρείται απόδειξη
ότι ένα BSSID είναι backhaul.

Κάθε scan καταγράφει start/completion, duration, status, failures και την κατάσταση
association/default route πριν και μετά. Αποτυχημένο scan δεν παράγει RSSI sample·
οι τελευταίες τιμές διατηρούνται μόνο ως `stale` όταν έχουν παλιώσει.

Στην ιστορική καρτέλα υπάρχει κοινό timeline για κάθε ανεξάρτητο node/band/BSSID
μαζί με latency, packet loss και συνολικό RX+TX. Τα κενά ανάμεσα σε RF observations
δεν ενώνονται με interpolation και οι αλλαγές καναλιού σημειώνονται ξεχωριστά.
Τα network samples συμπτύσσονται σε χρονικά buckets μόνο για την απεικόνιση· τα
στατιστικά RF υπολογίζονται στο πλήρες population της επιλεγμένης περιόδου.

## Configuration events και controlled experiments

Στην ιστορική καρτέλα μπορείς να καταγράψεις χειροκίνητα μετακίνηση mesh node,
αλλαγή parent/channel/channel width/transmit power, restart, firmware update,
αντικατάσταση hardware ή custom event. Αποθηκεύονται timestamp, affected node,
προηγούμενη και νέα τιμή και σημειώσεις. Τα events παραμένουν στο SQLite και
εμφανίζονται ως markers στο κοινό RF/network timeline.

Για κάθε event μπορείς να συγκρίνεις ισοδύναμα παράθυρα 30 λεπτών, 1 ώρας,
6 ή 24 ωρών πριν και μετά. Η σύγκριση περιλαμβάνει latency percentiles, loss,
availability, incidents, traffic load, RSSI variability, sample counts και
coverage. Αν το after window δεν έχει ολοκληρωθεί ή η κάλυψη είναι χαμηλή,
εμφανίζεται ρητά ως ανεπαρκής και δεν υπονοείται αιτιότητα.

Ο συγκεκριμένος Wi-Fi driver δεν εκθέτει noise floor. Γι' αυτό το dashboard δεν
παρουσιάζει υπολογισμένο SNR ή «θόρυβο» ως πραγματική μέτρηση. Η σάρωση δεν
συνδέει το Wi-Fi στο δίκτυο και δεν παράγει IP traffic προς το mesh.

## RF × network correlation

Η ιστορική ανάλυση ευθυγραμμίζει χρονικά τα πραγματικά network anomalies με τις
πιο πρόσφατες RF observations, λαμβάνοντας υπόψη το διάστημα RF scan. Δεν
παρεμβάλλει τιμές όταν λείπει RF sample και ένα αποτυχημένο scan δεν θεωρείται
εξαφάνιση BSSID. Για κάθε πιθανή ταξινόμηση εμφανίζονται supporting evidence,
contradictory evidence, οι σχετικές μετρήσεις, freshness, confidence και γνωστοί
περιορισμοί.

Τα client-facing RSSI από το Office δεν χαρακτηρίζονται ως backhaul telemetry.
Η κατηγορία «weak wireless backhaul» ενεργοποιείται μόνο για BSSID που έχει
δηλωθεί ρητά ως `network_role: backhaul`. Κάθε αποτέλεσμα είναι χρονική
συσχέτιση και όχι απόδειξη αιτιότητας.

## Προαιρετική τοπική AI ανάλυση με Ollama

Το historical view μπορεί προαιρετικά να ζητήσει επεξήγηση των ήδη υπολογισμένων
μετρήσεων από τοπικό Ollama. Το LLM δεν συμμετέχει στον collector, δεν αλλάζει
μετρήσεις και δεν αντικαθιστά τους explicit-evidence κανόνες fault isolation.
Λαμβάνει μόνο συμπαγές evidence packet με συγκεντρωτικά metrics, monitoring
coverage και σταθερά evidence IDs. Η structured JSON απάντηση επικυρώνεται και
ισχυρισμοί χωρίς γνωστό evidence reference απορρίπτονται.

Με εγκατεστημένο Ollama:

```bash
ollama pull qwen3.5:4b
```

Ενεργοποίησε στο προσωπικό `data/config.json` και επανεκκίνησε την εφαρμογή:

```json
{
  "llm_enabled": true,
  "llm_base_url": "http://127.0.0.1:11434",
  "llm_model": "qwen3.5:4b",
  "llm_timeout_seconds": 90
}
```

Η παραγωγή ξεκινά μόνο από το κουμπί **Ανάλυση επιλεγμένης περιόδου**. Τα
αποτελέσματα αποθηκεύονται σε ξεχωριστό πίνακα SQLite μαζί με model, prompt
version, χρονικό παράθυρο και hash εισόδου. Αποτυχημένες ή απενεργοποιημένες AI
κλήσεις δεν επηρεάζουν τη συλλογή δεδομένων.
