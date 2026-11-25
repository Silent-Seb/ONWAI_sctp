# What NGAP asks of the transport

Sources: TS 38.413 Rel-19 v19.4.0 (`/home/sebastian/workspace/specs/TS_spec/38413-j40.docx`) and TS 38.412, which is
**not** in that folder; everything attributed to TS 38.412 below is written from memory and marked **verify**.

| Rule | Source | Where it is implemented |
|---|---|---|
| The signalling connection provides **in-sequence delivery** of NGAP messages | 38.413 clause 6 | the adapter always sends ordered; `OutMessage::unordered` is never set |
| NGAP is **notified if the signalling connection breaks** | 38.413 clause 6 | `NgapEvent::AssociationLost` / `ClientEvent::Down` (reported once per association) |
| Non-UE-associated and UE-associated signalling are distinct services | 38.413 clause 5 | `StreamSelect::NonUe` / `StreamSelect::Ue` |
| NG Setup is the first NGAP procedure after the TNL association is operational | 38.413 clause 8.7.1.1 | `ClientEvent::Up { generation }`: the application sends NG Setup Request on every `Up` |
| TNL association add / update / remove through (RAN or AMF) Configuration Update | 38.413 clauses 8.7.2, 8.7.3 | `ManagedClient::update_peers`, `NgapServer::close_association`; the procedures themselves are the application's |
| `TNLAssociationUsage` (`ue`, `non-ue`, `both`) and `TNLAddressWeightFactor` (0..255) | 38.413 clauses 9.3.2.9, 9.3.2.10 | `TnlaInfo` (stored per association, no logic) |
| SCTP payload protocol identifier **60** | 38.412 (**verify**) | `NGAP_PPID`; a message with another PPID is returned as `NgapEvent::ForeignPpid` |
| Destination port **38412** | 38.412 (**verify**) | `NGAP_SCTP_PORT`, the AMF's default listening port |
| Stream 0 for non-UE-associated signalling; at least one other stream for UE-associated signalling; a UE keeps its stream | 38.412 (**verify**) | `NON_UE_STREAM`, `UeStreamMap`, `StreamPolicy` |
| The NG-RAN node initiates the association; one association can be multi-homed | 38.412 (**verify**) | O-CU is the connecting side; `bindx` / `connectx` multi-homing |
| N2 is protected with IPsec (NDS/IP), DTLS optional | 33.501 | out of scope: IPsec is transparent to the socket, DTLS is not implemented |

## Things this crate deliberately does not decide

* what to do with a message on a PPID other than 60 (reported, not dropped);
* the clause-10 reply to a faulty PDU (`NgapEvent::Invalid` carries the `DecodeError`; `error.reaction()` and
  `error.error_indication()` come from ONWAI_ngap);
* which TNL association of several to use for a UE (weights and usage are stored, not interpreted);
* retransmitting NG Setup, timers of any NGAP procedure, AP-ID allocation.

## To verify once TS 38.412 is available

1. PPID value, port number and which side initiates the association.
2. Whether stream 0 is *required* for non-UE-associated signalling or merely conventional, and whether some UE-associated
   messages may use it (the rule is believed to allow "a few").
3. The number of streams an NG-RAN node should request, and what the AMF does with a smaller answer (the adapter
   defaults to 8 and works with any count >= 1).
4. Behaviour on a PPID other than 60.
