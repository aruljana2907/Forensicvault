// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract EvidenceAnchor {

    struct Anchor {
        bytes32 merkleRoot;
        uint256 timestamp;
        string caseNumber;
    }

    mapping(bytes32 => Anchor) private anchors;

    event EvidenceAnchored(
        bytes32 indexed merkleRoot,
        string caseNumber,
        uint256 timestamp
    );

    function anchorEvidence(
        bytes32 merkleRoot,
        string memory caseNumber
    ) public {

        require(
            anchors[merkleRoot].timestamp == 0,
            "Evidence already anchored"
        );

        anchors[merkleRoot] = Anchor({
            merkleRoot: merkleRoot,
            timestamp: block.timestamp,
            caseNumber: caseNumber
        });

        emit EvidenceAnchored(
            merkleRoot,
            caseNumber,
            block.timestamp
        );
    }

    function getAnchor(
        bytes32 merkleRoot
    )
        public
        view
        returns (
            bytes32,
            uint256,
            string memory
        )
    {
        require(
            anchors[merkleRoot].timestamp != 0,
            "Evidence not found"
        );

        Anchor memory anchor = anchors[merkleRoot];

        return (
            anchor.merkleRoot,
            anchor.timestamp,
            anchor.caseNumber
        );
    }
}