# Community Specification Governance Policy 1.0

This document provides the governance policy for the Agent Evidence Bundle (AEB) specification and the other documents in this repository (the "Working Group"). It follows the Community Specification Governance Policy 1.0, with additions in sections 6 to 8 that are specific to AEB.

## 1.	Roles.

The Working Group includes the following roles.

**1.1.	Maintainer.** "Maintainers" are responsible for organizing activities around developing, maintaining, and updating the specification, for determining consensus and for coordinating appeals. The initial Maintainer is **Invictra**. The Working Group may select a new or additional Maintainer(s) upon Approval of the Working Group Participants.

**1.2.	Editor.** "Editors" are responsible for ensuring that the contents of the document accurately reflect the decisions that have been made by the group, and that the specification adheres to formatting and content guidelines. The initial Editor is **Invictra**. The Working Group may select a new Editor upon Approval of the Working Group Participants. The Editor publishes versions and holds the namespace domain in trust for the Working Group.

**1.3.	Participants.** "Participants" are those that have made Contributions to the Working Group subject to the Community Specification License.

**1.4.	Mapping Reviewers.** See section 7.

## 2.	Decision Making.

**2.1.	Consensus-Based Decision Making.** The Working Group makes decisions through a consensus process ("Approval" or "Approved"). While the agreement of all Participants is preferred, it is not required for consensus. Rather, the Maintainer will determine consensus based on their good faith consideration of a number of factors, including the dominant view of the Working Group Participants and the nature of support and objections. The Maintainer will document evidence of consensus in accordance with these requirements. If there is no consensus, the change waits.

**2.2.	Review Periods.** A change is merged only after at least 7 days of public review, or 14 days for changes to conformance levels, to redaction and erasure (SPEC section 6) or to seals (SPEC section 7).

**2.3.	Appeal Process.** Decisions may be appealed via a pull request or an issue, and that appeal will be considered by the Maintainer in good faith, who will respond in writing within a reasonable time.

## 3.	Ways of Working.

Inspired by [ANSI's Essential Requirements for Due Process](https://share.ansi.org/Shared%20Documents/Standards%20Activities/American%20National%20Standards/Procedures,%20Guides,%20and%20Forms/2020_ANSI_Essential_Requirements.pdf), the Working Group adheres to consensus-based due process requirements. These requirements apply to activities related to the development of consensus for approval, revision, reaffirmation, and withdrawal of the specification. Due process means that any person (organization, company, government agency, individual, etc.) with a direct and material interest has a right to participate by: a) expressing a position and its basis, b) having that position considered, and c) having the right to appeal. Due process allows for equity and fair play. The following constitute the minimum acceptable due process requirements for the development of consensus.

**3.1.	Openness.** Participation shall be open to all persons who are directly and materially affected by the activity in question. There shall be no undue financial barriers to participation. Voting membership on the consensus body shall not be conditional upon membership in any organization, nor unreasonably restricted on the basis of technical qualifications or other such requirements.

**3.2.	Lack of Dominance.** The development process shall not be dominated by any single interest category, individual or organization. Dominance means a position or exercise of dominant authority, leadership, or influence by reason of superior leverage, strength, or representation to the exclusion of fair and equitable consideration of other viewpoints. While Invictra is the only Maintainer, this requirement is the main reason for the hand-off in section 6.

**3.3.	Balance.** The development process should have a balance of interests. Participants from diverse interest categories shall be sought with the objective of achieving balance.

**3.4.	Coordination and Harmonization.** Good faith efforts shall be made to resolve potential conflicts between and among deliverables developed under this Working Group and existing industry standards. See section 8.

**3.5.	Consideration of Views and Objections.** Prompt consideration shall be given to the written views and objections of all Participants.

**3.6.	Written procedures.** This governance document and other materials documenting the specification development process shall be available to any interested person.

## 4.	Specification Development Process.

**4.1.	Pre-Draft.** Any Participant may submit a proposed initial draft document as a candidate Draft Specification of the Working Group. The Maintainer will designate each submission as a "Pre-Draft" document.

**4.2.	Draft.** Each Pre-Draft document must first be Approved to become a "Draft Specification". Once the Working Group approves a document as a Draft Specification, the Draft Specification becomes the basis for all going forward work on that specification. Every normative change to a Draft Specification needs a conformance case that shows it, valid or invalid.

**4.3.	Working Group Approval.** Once the Working Group believes it has achieved the objectives for its specification as described in the Scope, it will Approve that Draft Specification and progress it to "Approved Specification" status. For AEB version 1, this is the release marked "1.0 final", after which the promises in `COMPATIBILITY.md` apply.

**4.4.	Publication and Submission.** Upon the designation of a Draft Specification as an Approved Specification, the Maintainer will publish the Approved Specification in a manner agreed upon by the Working Group Participants. The publication of an Approved Specification in a publicly accessible manner must include the terms under which the Approved Specification is being made available.

**4.5.	Submissions to Standards Bodies.** No Draft Specification or Approved Specification may be submitted to another standards development organization without Working Group Approval. Upon reaching Approval, the Maintainer will coordinate the submission of the applicable Draft Specification or Approved Specification to another standards development organization. Working Group Participants that developed that Draft Specification or Approved Specification agree to grant the copyright rights necessary to make those submissions.

## 5.	Non-Confidential, Restricted Disclosure.

Information disclosed in connection with any Working Group activity, including but not limited to meetings, Contributions, and submissions, is not confidential, regardless of any markings or statements to the contrary. Notwithstanding the foregoing, if the Working Group is collaborating via a private repository, the Participants will not make any public disclosures of that information contained in that private repository without the Approval of the Working Group.

## 6.	Path to a Foundation.

The intended long-term home is the Linux Foundation's Agentic AI Foundation. The Maintainer will propose the hand-off when both conditions hold:

1. At least **2 independent implementations** pass the full conformance suite. Independent means written by different organizations, not sharing verifier code with the reference verifier.
2. At least **3 adopters** produce or accept AEB bundles in real use, from at least 2 different organizations other than Invictra.

At hand-off, the repository, the namespace domain and any trademark move to the foundation, and the foundation's process replaces this one. Published identifiers do not change (SPEC section 10.1).

## 7.	Mapping Maintainers.

The regulation and framework mappings in `mappings/` are maintained separately from the specification.

**7.1.	Reviewers.** Each mapping file has named reviewers: people qualified in that framework, for example an audit partner for SOC 2 or counsel for the EU AI Act.

**7.2.	Signed Mapping Packs.** A reviewer approves a specific version of a mapping file by signing it. The signed set of mapping files for a release is a "signed mapping pack". Auditors and relying parties should rely only on signed mapping packs.

**7.3.	Drafts.** Unsigned mapping files are drafts, marked "unreviewed draft, not legal advice", with an empty reviewer field. The reference verifier shows that status. A mapping version that is changed after signing loses its signature and returns to draft status.

**7.4.	List of Reviewers.** The Maintainer keeps the list of mapping reviewers here once the first is appointed. There are none yet.

## 8.	Standards Alignment.

The Working Group follows the IETF work on agent audit records and SCITT, and ISO/IEC 24970. AEB carries and references those formats rather than competing with them (SPEC section 15). Where an IETF format covers the same ground, AEB adopts it or maps to it.

---

Sections 1 to 5 are adapted from the Community Specification Governance Policy 1.0 (https://github.com/CommunitySpecification/1.0, Joint Development Foundation), with attribution as required by the source.
