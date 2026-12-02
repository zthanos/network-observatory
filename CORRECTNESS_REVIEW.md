# Phase 2 critical correctness review

## Root causes

1. Ο κανόνας mesh-backhaul έλεγχε ότι απέτυχε το Living room, αλλά δεν απαιτούσε
   explicit, recent `success` από το Office. Έτσι ένα `UNCONFIGURED` Office άφηνε
   τον downstream κανόνα να ενεργοποιηθεί.
2. Το legacy Internet loss και το per-target loss ξεκίνησαν σε διαφορετικές
   χρονικές στιγμές. Στο audit, το legacy population είχε 921 samples ενώ κάθε
   νέο configured target είχε 140. Τα ποσοστά 9.66% και 22.86% ήταν συνεπώς
   διαφορετικά windows, όχι ο ίδιος υπολογισμός.
3. Οι τέσσερις configured στόχοι είχαν τα ίδια 32 timeout cycles, αλλά ξεχωριστά
   target IDs/addresses/rows. Στα επιτυχημένα correlated cycles οι τιμές ήταν
   κοντινές και όχι αντιγραμμένες (ενδεικτικά 904/904/912/920 ms). Αυτό είναι
   συμβατό με κοινή upstream διαταραχή, αλλά δεν αποδεικνύει φυσική αιτία.
4. Το NetHogs identity μπορούσε να περιέχει ολόκληρο command line. Το parser
   χρησιμοποιούσε τμήμα του ως display name.
5. Η αυτόματη MAC→IP αντιστοίχιση χρησιμοποιούσε neighbor-table entry απευθείας
   ως probe target, χωρίς να διακρίνει candidate από verified address.

## Corrections

- Explicit-evidence classifier with freshness, coverage and missing/stale states.
- Legacy incidents visibly marked unverified; unsupported active legacy state is
  not carried forward.
- Raw per-probe start/finish/duration diagnostics and locale-stable ping parsing.
- Per-metric sample population and observation window in the UI.
- Passive MAC candidates plus optional user-initiated `arp-scan`; no automatic
  assignment. Verification requires agreement between neighbor table and scan.
- Sanitized application basenames for new and historical process metadata.
- Correlation is explicitly not presented as causation.

## Physical validation still required

Software measurements alone cannot prove radio interference, AX3000 backhaul
quality, upstream line condition or another LAN client's traffic. Confirmed
satellite management IPs, controlled Ethernet-vs-wireless comparisons and, if
needed later, router-side telemetry are still required for those conclusions.
