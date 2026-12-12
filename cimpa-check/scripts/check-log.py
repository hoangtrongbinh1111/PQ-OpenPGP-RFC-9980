#!/usr/bin/env python3
"""Verdict of a CiMPA run.  Usage: check-log.py <cimpa.log>
Prints: status discharged not_discharged failed_commands
status = PROVED iff `PROOF FINISHED!` is printed and nothing failed."""
import sys
t = open(sys.argv[1], errors='replace').read()
ok = t.count('The goal was discharged')
bad = t.count('The goal was not discharged')
fail = t.count('Command failed') + t.count('cannot parse') + t.count('Error') + t.count('No parse') + t.count('Invalid')
fin = 'PROOF FINISHED!' in t
st = 'PROVED' if fin and bad == 0 and fail == 0 else ('INCOMPLETE' if bad or not fin else 'ERROR')
print('%s\t%d\t%d\t%d' % (st, ok, bad, fail))
