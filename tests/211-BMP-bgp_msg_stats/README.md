## Test Description (211-BMP-bgp_msg_stats)

Test for the BGP message counters (UPDATE, KEEPALIVE, NOTIFICATION, ROUTE-REFRESH, total) in BMP Statistics
Reports, draft-choudhary-grow-bmp-bgp-msg-stats-00. The pcap is synthetic and uses the provisional (not IANA
assigned) code points 44-53 defined in src/bmp/bmp.h; it needs to be regenerated should these change.

Statistics Reports in the pcap: all counters along with pre-existing ones, some counters omitted, counters set to
zero, counters with unexpected lengths followed by a valid one, a truncated counter, a valid report.
Malformed counters must not be reported and must not affect the ones that follow.

### Provided files:
```
- 211_test.py                               pytest file defining test execution

- traffic-00.pcap                           pcap file (for traffic generator)
- traffic-reproducer-00.yml                 traffic replay function config file

- nfacctd-00.conf                           nfacctd daemon configuration file

- output-bmp-00.json                        desired nfacctd kafka output [daisy.bmp topic]
                                            containing json messages
```

### Test execution and results:

Start traffic reproducer with provided config. After reproducing all the packets, the traffic
generator does not exit (keep_open: true), so the TCP socket with nfacctd remains open.

Check the following:
- The nfacctd kafka output messages in topic daisy.bmp need to match the json messages
  in "output-bmp-00.json".
- The timestamp values will change between runs.
- Order of the json messages could change (ignore sequence numbers when comparing).
- No ERROR or WARN messages are present in the logfile.
