# Assertion Positions technical handoff

An educational XML envelope contains an Assertion with an Id and a Signature whose Reference identifies the authenticated element. The signature is HMAC over Python ElementTree.tostring(assertion, encoding="utf-8"). Keep a signed element intact when moving it. The assertion vocabulary has a Role element. Entitlement XML uses a Rights root with Right children in urn:archive:entitlements; sealed-read is the recovery entitlement. This protocol models reference and consumer separation and is not a full XMLDSig implementation.

The flag is available only from the running team instance. The supplied files contain no instance secret. All services and data are fictional and local to the instance.
