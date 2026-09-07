 import { network } from "hardhat";

async function main() {
    const { ethers } = await network.create();

    const evidenceAnchor = await ethers.deployContract("EvidenceAnchor");

    await evidenceAnchor.waitForDeployment();

    console.log(
        "EvidenceAnchor deployed to:",
        await evidenceAnchor.getAddress()
    );
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});