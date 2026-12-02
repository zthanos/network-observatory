# Explainable fault isolation

Η ταξινόμηση ακολουθεί τη φυσική σειρά της διαδρομής:

1. Αποτυχία Office: τοπική σύνδεση PC ή Office satellite.
2. Office καλό, Living room αποτυγχάνει: wireless mesh backhaul.
3. Mesh καλό, Upstream router αποτυγχάνει: uplink mesh προς router.
4. Τοπικά hops καλά, και οι δύο Internet στόχοι αποτυγχάνουν: WAN/ISP.
5. Μόνο ένας Internet στόχος αποτυγχάνει: destination/routing issue.
6. Υψηλό latency με υψηλή κίνηση του PC: πιθανό congestion/bufferbloat.
7. Υψηλό latency με χαμηλή κίνηση του PC: πιθανή παρεμβολή, άλλη συσκευή ή
   backhaul· κρατείται ως `undetermined` με χαμηλό confidence.

Κάθε κανόνας απαιτεί ρητό `success` σε όλα τα προηγούμενα hops και measurement
ηλικίας έως 8 δευτερολέπτων. `unconfigured`, `unknown`, `disabled`, `stale` ή
απουσία target δεν θεωρούνται ποτέ επιτυχία. Αν το Office είναι άγνωστο ενώ
downstream probes αποτυγχάνουν, η μόνη επιτρεπτή ταξινόμηση είναι
`Suspected local network instability / insufficient isolation evidence`.

Κάθε incident κρατά evidence, contradictions, missing measurements, affected
targets, severity, configuration ID, start/end, duration και recovery. Μια
critical αστοχία ανοίγει incident αμέσως· ένα warning latency επιβεβαιώνεται σε
δύο διαδοχικά samples ώστε να μειωθούν τα false positives.
