import { describe, it, expect } from "vitest";
import { recoverTransactionAddress, parseTransaction, encodeFunctionData, erc20Abi, type Address } from "viem";
import { mnemonicToAccount } from "viem/accounts";
import { accountFromSecret, signNativeTransfer, signErc20Transfer, erc20TransferData, type TxParams } from "../src/sweep/signer.js";

const ABANDON =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const params: TxParams = {
  chainId: 1,
  nonce: 0,
  gas: 21000n,
  maxFeePerGas: 30_000_000_000n,
  maxPriorityFeePerGas: 1_000_000_000n,
};

describe("本地离线签名器（无网络、无资金，签名可自证）", () => {
  it("助记词得到的账户地址与推导一致", () => {
    expect(accountFromSecret(ABANDON).address).toBe("0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
  });

  it("私钥=1 得到公认地址", () => {
    const a = accountFromSecret("0x0000000000000000000000000000000000000000000000000000000000000001");
    expect(a.address).toBe("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
  });

  it("原生转账：签名后能还原出正确的签名者地址", async () => {
    const acct = accountFromSecret(ABANDON);
    const to = "0x1111111111111111111111111111111111111111" as Address;
    const signed = await signNativeTransfer(acct, to, 10n ** 16n, params);
    expect(signed.startsWith("0x")).toBe(true);
    const from = await recoverTransactionAddress({ serializedTransaction: signed });
    expect(from.toLowerCase()).toBe(acct.address.toLowerCase());
    const parsed = parseTransaction(signed);
    expect(parsed.to?.toLowerCase()).toBe(to.toLowerCase());
    expect(parsed.value).toBe(10n ** 16n);
  });

  it("ERC20 归集：签名指向代币合约、calldata 为 transfer、签名者正确", async () => {
    const acct = accountFromSecret(ABANDON);
    const token = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" as Address; // USDC
    const to = "0x2222222222222222222222222222222222222222" as Address;
    const signed = await signErc20Transfer(acct, token, to, 1_000_000n, { ...params, gas: 65000n });
    const from = await recoverTransactionAddress({ serializedTransaction: signed });
    expect(from.toLowerCase()).toBe(acct.address.toLowerCase());
    const parsed = parseTransaction(signed);
    expect(parsed.to?.toLowerCase()).toBe(token.toLowerCase());
    expect(parsed.data?.startsWith("0xa9059cbb")).toBe(true); // transfer(address,uint256) 选择器
  });

  it("乱序助记词应拒绝签名（提示先还原）", () => {
    const scrambled = ABANDON.split(" ").reverse().join(" ");
    expect(() => accountFromSecret(scrambled)).toThrow();
  });
});

describe("对拍 viem —— 纯签名器产出与 viem 字节完全一致", () => {
  const to = "0x1111111111111111111111111111111111111111" as Address;
  const token = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" as Address;

  it("原生转账字节一致", async () => {
    const mine = await signNativeTransfer(accountFromSecret(ABANDON), to, 12_345_678_901_234_567n, { ...params, nonce: 3 });
    const v = mnemonicToAccount(ABANDON);
    const theirs = await v.signTransaction({
      to, value: 12_345_678_901_234_567n, type: "eip1559",
      chainId: params.chainId, nonce: 3, gas: params.gas,
      maxFeePerGas: params.maxFeePerGas, maxPriorityFeePerGas: params.maxPriorityFeePerGas,
    });
    expect(mine).toBe(theirs);
  });

  it("ERC20 转账字节一致（含 calldata）", async () => {
    const p = { ...params, gas: 65000n, nonce: 0 };
    const mine = await signErc20Transfer(accountFromSecret(ABANDON), token, to, 1_000_000n, p);
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [to, 1_000_000n] });
    expect(erc20TransferData(to, 1_000_000n)).toBe(data); // calldata 也一致
    const v = mnemonicToAccount(ABANDON);
    const theirs = await v.signTransaction({
      to: token, value: 0n, data, type: "eip1559",
      chainId: p.chainId, nonce: p.nonce, gas: p.gas,
      maxFeePerGas: p.maxFeePerGas, maxPriorityFeePerGas: p.maxPriorityFeePerGas,
    });
    expect(mine).toBe(theirs);
  });
});
