# Phase 2 metrics

- `P50/P95/P99`: percentiles μόνο από επιτυχημένα ping samples.
- `Jitter`: μέση απόλυτη διαφορά μεταξύ διαδοχικών επιτυχημένων latency samples.
- `Loss`: `timeout`, `unreachable` ή `error` προς όλα τα μετρημένα samples.
- `Availability`: επιτυχημένα προς όλα τα μετρημένα samples.
- `disabled` και `unconfigured`: αποθηκεύονται ως κατάσταση αλλά εξαιρούνται από loss/availability.
- `Consecutive failures`: τρέχον συνεχόμενο run αποτυχιών.
- `Longest failure run`: μεγαλύτερο συνεχόμενο run στο επιλεγμένο παράθυρο.

Τα raw samples παραμένουν στη SQLite ώστε τα παράθυρα 1 ώρας, 24 ωρών και
7/10/14 ημερών να υπολογίζονται εκ νέου και όχι από μέσους όρους ποσοστών.

Το legacy overview και τα per-target probes είναι διαφορετικοί πληθυσμοί. Το UI
εμφανίζει για κάθε metric το δικό του `N`, πρώτο/τελευταίο timestamp και coverage.
Δεν συγκρίνεται ή συγχωνεύεται loss ποσοστό χωρίς κοινό observation window.

Κάθε raw probe κρατά cycle timestamp, δικό του start/finish timestamp, execution
duration, target ID, address, status και latency. Τα probes εκτελούνται σε
ξεχωριστά worker threads και δεν μοιράζονται mutable result objects.
