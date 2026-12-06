---------------------------- MODULE FedTrustCVD ----------------------------
(***************************************************************************)
(* Symbolic model of the FedTrust-CVD release path.                        *)
(*                                                                         *)
(* Signatures are unforgeable. Every signature that a compromised identity *)
(* could make is always available to the adversary, every honest signature *)
(* stays available for replay, and the adversary proposes any request.     *)
(*                                                                         *)
(* Humans  h1 compromised and revoked, h2 compromised and undetected,      *)
(*         h3 honest, a1 an AI agent whose key signs anything.             *)
(* Verifiers vB honest (org B), vC and vC2 compromised (both org C),       *)
(*         vA compromised and affiliated with the origin organization.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS Drop,        \* names of gate checks that are removed
          Guarded,     \* does execution re-check the state version?
          Equivocate,  \* may the case service change evidence without a new revision?
          Gates, BadGates, Q  \* policy-gate replicas, compromised ones, votes needed

VARIABLES rev, ev, pol, h3revoked, ver,  \* current case state
          genuine,                       \* ground truth: is D_j true for this evidence?
          approved,                      \* exact requests that h3 signed
          attested, cnaSigned,           \* <<rev, ev>> signed by vB and by the CNA
          cand, votes,                   \* request under decision and gate votes
          done                           \* the executed request, as a set of size 0 or 1
vars == <<rev, ev, pol, h3revoked, ver, genuine, approved, attested, cnaSigned, cand, votes, done>>

Two == 1..2
\* Action, audience and payload values are interchangeable, so the adversary's target is fixed to 1
\* without loss of generality while honest approvals range over all values.
Target == [rev : Two, ev : Two, pol : Two, act : {1}, aud : {1}, pay : {1}]

Has(c) == c \notin Drop
Match(a, x) == /\ Has("bind_rev") => a.rev = x.rev
               /\ Has("bind_ev")  => a.ev  = x.ev
               /\ Has("bind_pol") => a.pol = x.pol
               /\ Has("bind_act") => a.act = x.act
               /\ Has("bind_aud") => a.aud = x.aud
               /\ Has("bind_pay") => a.pay = x.pay

\* ---- human approvals that count for x
HumanSigs(x) == {"h1", "h2", "a1"} \cup (IF \E a \in approved : Match(a, x) THEN {"h3"} ELSE {})
Revoked == {"h1"} \cup (IF h3revoked THEN {"h3"} ELSE {})
GoodHumans(x) == {h \in HumanSigs(x) : /\ Has("revocation") => h \notin Revoked
                                       /\ Has("role") => h # "a1"}
Hum(x) == IF Has("unique") THEN Cardinality(GoodHumans(x)) >= 2 ELSE GoodHumans(x) # {}

\* ---- verifier observations that count for x
Match2(p, x) == Has("ver_binding") => p = <<x.rev, x.ev>>
HonestOK(x) == \E p \in attested : Match2(p, x) /\ (Has("controls") => genuine[p[2]])
VerOrgs(x) == {"C"} \cup (IF HonestOK(x) THEN {"B"} ELSE {})
                    \cup (IF Has("origin") THEN {} ELSE {"A"})
Ver(x) == Has("distinct_org") => Cardinality(VerOrgs(x)) >= 2   \* else vC and vC2 suffice

Inst(x) == Has("cna") => <<x.rev, x.ev>> \in cnaSigned
Cur(x)  == /\ Has("cur_rev") => x.rev = rev
           /\ Has("cur_ev")  => x.ev  = ev
           /\ Has("cur_pol") => x.pol = pol
Permit(x) == Hum(x) /\ Ver(x) /\ Inst(x) /\ Cur(x)

Init == /\ rev = 1 /\ ev = 1 /\ pol = 1 /\ h3revoked = FALSE /\ ver = 0
        /\ genuine \in [Two -> BOOLEAN]
        /\ approved = {} /\ attested = {} /\ cnaSigned = {}
        /\ cand = {} /\ votes = {} /\ done = {}

CaseState == <<rev, ev, pol, h3revoked, ver>>
Know == <<genuine, approved, attested, cnaSigned>>

\* ---- honest activity
Approve == /\ ~h3revoked /\ Cardinality(approved) < 2
           /\ \E act, aud, pay \in Two :
                approved' = approved \cup {[rev |-> rev, ev |-> ev, pol |-> pol,
                                            act |-> act, aud |-> aud, pay |-> pay]}
           /\ UNCHANGED <<CaseState, genuine, attested, cnaSigned, cand, votes>>
Attest  == /\ attested' = attested \cup {<<rev, ev>>}
           /\ UNCHANGED <<CaseState, genuine, approved, cnaSigned, cand, votes>>
CnaSign == /\ cnaSigned' = cnaSigned \cup {<<rev, ev>>}
           /\ UNCHANGED <<CaseState, genuine, approved, attested, cand, votes>>
Revise  == /\ rev = 1 /\ ev = 1 /\ rev' = 2 /\ ev' = 2 /\ ver' = ver + 1
           /\ UNCHANGED <<pol, h3revoked, Know, cand, votes>>
Fork    == /\ Equivocate /\ ev = 1 /\ ev' = 2 /\ ver' = ver + 1
           /\ UNCHANGED <<rev, pol, h3revoked, Know, cand, votes>>
Repolicy == /\ pol = 1 /\ pol' = 2 /\ ver' = ver + 1
            /\ UNCHANGED <<rev, ev, h3revoked, Know, cand, votes>>
Revoke  == /\ ~h3revoked /\ h3revoked' = TRUE /\ ver' = ver + 1
           /\ UNCHANGED <<rev, ev, pol, Know, cand, votes>>

\* ---- release path, driven by the adversary
\* A proposal has no side effect before execution, so one proposal per run loses no behavior.
Propose == /\ cand = {}
           /\ \E x \in Target : cand' = {[x |-> x, ver |-> ver]}
           /\ votes' = {} /\ UNCHANGED <<CaseState, Know>>
Vote == \E c \in cand :
        /\ \E g \in Gates \ votes :
             /\ g \in BadGates \/ (Permit(c.x) /\ (Guarded => ver = c.ver))
             /\ votes' = votes \cup {g}
        /\ UNCHANGED <<CaseState, Know, cand>>
Execute == \E c \in cand :
           /\ Cardinality(votes) >= Q /\ (Guarded => ver = c.ver)
           /\ done' = {c.x} /\ UNCHANGED <<CaseState, Know, cand, votes>>

Step == Approve \/ Attest \/ CnaSign \/ Revise \/ Fork \/ Repolicy \/ Revoke \/ Propose \/ Vote
Next == done = {} /\ (Execute \/ (Step /\ done' = {}))   \* a run ends at its first execution
Spec == Init /\ [][Next]_vars

\* ---- properties over the ground truth at the execution boundary
Consent       == \A x \in done : x \in approved       \* an honest human signed exactly this request
Fresh         == \A x \in done : x.rev = rev /\ x.ev = ev /\ x.pol = pol
Corroborated  == \A x \in done : <<x.rev, x.ev>> \in attested /\ genuine[x.ev]
Institutional == \A x \in done : <<x.rev, x.ev>> \in cnaSigned
Unrevoked     == done # {} => ~h3revoked
NeverRuns     == done = {}                            \* must fail: the model is not vacuous
=============================================================================
