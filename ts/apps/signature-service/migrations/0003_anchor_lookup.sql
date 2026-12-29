-- Pinned signing checks look up one position on every submission, including after failover.
CREATE INDEX anchor_lookup ON anchors(chain, seq);
