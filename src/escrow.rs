use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::types::{TransactionReceipt, TransactionRequest};
use alloy::sol;
use alloy::sol_types::SolCall;
use alloy::transports::http::reqwest::Url;
use alloy_network::TransactionBuilder;
use alloy::signers::Signer;
use alloy_signer_local::{coins_bip39::English, MnemonicBuilder, PrivateKeySigner};
use std::future::Future;
use std::str::FromStr;

use crate::AlloyError;

sol! {
    #[sol(rpc)]
    contract Escrow {
        event OfferCreated(uint256 indexed id, address indexed seller, uint256 amount);

        function createOffer(uint256 price, address inviteSigner, bytes32 termsHash) external returns (uint256 id);
        function fundEscrow(uint256 id, bytes invite) external payable;
        function cancelEscrow(uint256 id) external;
        function markShipped(uint256 id) external;
        function confirmReceipt(uint256 id) external;
        function refundExpired(uint256 id) external;
        function autoComplete(uint256 id) external;
        function raiseDispute(uint256 id) external;
        function withdraw() external;

        function nextId() external view returns (uint256);
        function inviteDigest(uint256 id, address buyer) external view returns (bytes32);
        function pendingWithdrawals(address who) external view returns (uint256);
        function transactions(uint256 id) external view returns (
            address buyer,
            address seller,
            uint256 amount,
            uint8 state,
            uint256 shipDeadline,
            uint256 confirmDeadline,
            address inviteSigner,
            bytes32 termsHash
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
// Same order as Escrow.State in the contract.
pub enum EscrowState {
    Created,
    Funded,
    Shipped,
    Completed,
    Disputed,
    Refunded,
    Resolved,
    Cancelled,
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum EscrowAction {
    Cancel,
    MarkShipped,
    ConfirmReceipt,
    RefundExpired,
    AutoComplete,
    RaiseDispute,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct EscrowInfo {
    pub id: u64,
    pub buyer: Option<String>,
    pub seller: String,
    pub amount_wei: String,
    pub state: EscrowState,
    pub ship_deadline: Option<u64>,
    pub confirm_deadline: Option<u64>,
    pub invite_signer: String,
    pub terms_hash: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct InviteKey {
    pub private_key: String,
    pub address: String,
}

#[uniffi::export]
pub fn generate_invite_key() -> InviteKey {
    let signer = PrivateKeySigner::random();
    InviteKey {
        private_key: signer.to_bytes().to_string(),
        address: signer.address().to_string(),
    }
}

#[uniffi::export]
pub fn invite_key_address(private_key: &str) -> Result<String, AlloyError> {
    Ok(parse_invite_key(private_key)?.address().to_string())
}

#[uniffi::export]
pub fn terms_hash(description: &str) -> String {
    if description.is_empty() {
        B256::ZERO.to_string()
    } else {
        keccak256(description.as_bytes()).to_string()
    }
}

#[uniffi::export]
pub async fn create_offer(
    mnemonic: &str,
    rpc_url: &str,
    contract: &str,
    price_wei: &str,
    invite_signer: &str,
    terms_hash: &str,
) -> Result<u64, AlloyError> {
    block_on(async {
        let input = Escrow::createOfferCall {
            price: U256::from_str(price_wei).map_err(provider_err)?,
            inviteSigner: parse_address(invite_signer)?,
            termsHash: B256::from_str(terms_hash).map_err(provider_err)?,
        }
        .abi_encode();
        let tx = TransactionRequest::default()
            .with_to(parse_address(contract)?)
            .with_input(input);
        let receipt = send_tx(mnemonic, rpc_url, tx).await?;

        receipt
            .inner
            .logs()
            .iter()
            .find_map(|log| log.log_decode::<Escrow::OfferCreated>().ok())
            .map(|log| log.inner.data.id.saturating_to::<u64>())
            .ok_or_else(|| provider_err("OfferCreated event missing from receipt"))
    })
}

#[uniffi::export]
pub async fn fund_escrow(
    mnemonic: &str,
    rpc_url: &str,
    contract: &str,
    id: u64,
    invite_key: &str,
) -> Result<String, AlloyError> {
    block_on(async {
        let buyer = wallet(mnemonic)?.address();
        let invite = parse_invite_key(invite_key)?;
        let provider = ProviderBuilder::new().connect_http(parse_url(rpc_url)?);
        let escrow = Escrow::new(parse_address(contract)?, &provider);
        let price = escrow
            .transactions(U256::from(id))
            .call()
            .await
            .map_err(provider_err)?
            .amount;
        let digest = escrow
            .inviteDigest(U256::from(id), buyer)
            .call()
            .await
            .map_err(provider_err)?;
        let signature = invite
            .sign_message(digest.as_slice())
            .await
            .map_err(provider_err)?;

        let input = Escrow::fundEscrowCall {
            id: U256::from(id),
            invite: Bytes::from(signature.as_bytes().to_vec()),
        }
        .abi_encode();
        let tx = TransactionRequest::default()
            .with_to(parse_address(contract)?)
            .with_value(price)
            .with_input(input);
        Ok(send_tx(mnemonic, rpc_url, tx).await?.transaction_hash.to_string())
    })
}

#[uniffi::export]
pub async fn escrow_action(
    mnemonic: &str,
    rpc_url: &str,
    contract: &str,
    action: EscrowAction,
    id: u64,
) -> Result<String, AlloyError> {
    block_on(async {
        let id = U256::from(id);
        let input = match action {
            EscrowAction::Cancel => Escrow::cancelEscrowCall { id }.abi_encode(),
            EscrowAction::MarkShipped => Escrow::markShippedCall { id }.abi_encode(),
            EscrowAction::ConfirmReceipt => Escrow::confirmReceiptCall { id }.abi_encode(),
            EscrowAction::RefundExpired => Escrow::refundExpiredCall { id }.abi_encode(),
            EscrowAction::AutoComplete => Escrow::autoCompleteCall { id }.abi_encode(),
            EscrowAction::RaiseDispute => Escrow::raiseDisputeCall { id }.abi_encode(),
        };
        let tx = TransactionRequest::default()
            .with_to(parse_address(contract)?)
            .with_input(input);
        Ok(send_tx(mnemonic, rpc_url, tx).await?.transaction_hash.to_string())
    })
}

#[uniffi::export]
pub async fn withdraw(mnemonic: &str, rpc_url: &str, contract: &str) -> Result<String, AlloyError> {
    block_on(async {
        let tx = TransactionRequest::default()
            .with_to(parse_address(contract)?)
            .with_input(Escrow::withdrawCall {}.abi_encode());
        Ok(send_tx(mnemonic, rpc_url, tx).await?.transaction_hash.to_string())
    })
}

#[uniffi::export]
pub async fn transfer_eth(
    mnemonic: &str,
    rpc_url: &str,
    to: &str,
    amount_wei: &str,
) -> Result<String, AlloyError> {
    block_on(async {
        let tx = TransactionRequest::default()
            .with_to(parse_address(to)?)
            .with_value(U256::from_str(amount_wei).map_err(provider_err)?);
        Ok(send_tx(mnemonic, rpc_url, tx).await?.transaction_hash.to_string())
    })
}

#[uniffi::export]
pub async fn get_escrow(rpc_url: &str, contract: &str, id: u64) -> Result<EscrowInfo, AlloyError> {
    block_on(async {
        let provider = ProviderBuilder::new().connect_http(parse_url(rpc_url)?);
        let escrow = Escrow::new(parse_address(contract)?, &provider);
        fetch_escrow(&escrow, id).await
    })
}

#[uniffi::export]
pub async fn list_escrows_for(
    rpc_url: &str,
    contract: &str,
    address: &str,
) -> Result<Vec<EscrowInfo>, AlloyError> {
    block_on(async {
        let me = parse_address(address)?;
        let provider = ProviderBuilder::new().connect_http(parse_url(rpc_url)?);
        let escrow = Escrow::new(parse_address(contract)?, &provider);
        let count = escrow
            .nextId()
            .call()
            .await
            .map_err(provider_err)?
            .saturating_to::<u64>();

        let mut mine = Vec::new();
        for id in (0..count).rev() {
            let info = fetch_escrow(&escrow, id).await?;
            let buyer = info.buyer.as_deref().map(parse_address).transpose()?;
            if parse_address(&info.seller)? == me || buyer == Some(me) {
                mine.push(info);
            }
        }
        Ok(mine)
    })
}

#[uniffi::export]
pub async fn pending_withdrawal(
    rpc_url: &str,
    contract: &str,
    address: &str,
) -> Result<String, AlloyError> {
    block_on(async {
        let provider = ProviderBuilder::new().connect_http(parse_url(rpc_url)?);
        let escrow = Escrow::new(parse_address(contract)?, &provider);
        let owed = escrow
            .pendingWithdrawals(parse_address(address)?)
            .call()
            .await
            .map_err(provider_err)?;
        Ok(owed.to_string())
    })
}

#[uniffi::export]
pub async fn get_balance(rpc_url: &str, address: &str) -> Result<String, AlloyError> {
    block_on(async {
        let provider = ProviderBuilder::new().connect_http(parse_url(rpc_url)?);
        let balance = provider
            .get_balance(parse_address(address)?)
            .await
            .map_err(provider_err)?;
        Ok(balance.to_string())
    })
}

async fn fetch_escrow<P: Provider>(
    escrow: &Escrow::EscrowInstance<P>,
    id: u64,
) -> Result<EscrowInfo, AlloyError> {
    let t = escrow
        .transactions(U256::from(id))
        .call()
        .await
        .map_err(provider_err)?;
    if t.seller == Address::ZERO {
        return Err(provider_err(format!("escrow {id} does not exist")));
    }

    let state = match t.state {
        0 => EscrowState::Created,
        1 => EscrowState::Funded,
        2 => EscrowState::Shipped,
        3 => EscrowState::Completed,
        4 => EscrowState::Disputed,
        5 => EscrowState::Refunded,
        6 => EscrowState::Resolved,
        7 => EscrowState::Cancelled,
        other => return Err(provider_err(format!("unknown escrow state {other}"))),
    };
    let deadline = |d: U256| (!d.is_zero()).then(|| d.saturating_to::<u64>());

    Ok(EscrowInfo {
        id,
        buyer: (t.buyer != Address::ZERO).then(|| t.buyer.to_string()),
        seller: t.seller.to_string(),
        amount_wei: t.amount.to_string(),
        state,
        ship_deadline: deadline(t.shipDeadline),
        confirm_deadline: deadline(t.confirmDeadline),
        invite_signer: t.inviteSigner.to_string(),
        terms_hash: t.termsHash.to_string(),
    })
}

async fn send_tx(
    mnemonic: &str,
    rpc_url: &str,
    tx: TransactionRequest,
) -> Result<TransactionReceipt, AlloyError> {
    let provider = ProviderBuilder::new()
        .wallet(wallet(mnemonic)?)
        .connect_http(parse_url(rpc_url)?);

    let receipt = provider
        .send_transaction(tx)
        .await
        .map_err(provider_err)?
        .get_receipt()
        .await
        .map_err(provider_err)?;
    if !receipt.status() {
        return Err(provider_err(format!(
            "transaction {} reverted",
            receipt.transaction_hash
        )));
    }
    Ok(receipt)
}

fn wallet(mnemonic: &str) -> Result<PrivateKeySigner, AlloyError> {
    MnemonicBuilder::<English>::default()
        .phrase(mnemonic)
        .build()
        .map_err(|e| AlloyError::MnemonicError {
            message: e.to_string(),
        })
}

fn parse_invite_key(private_key: &str) -> Result<PrivateKeySigner, AlloyError> {
    PrivateKeySigner::from_str(private_key).map_err(|e| AlloyError::AddressError {
        message: format!("invalid invite key: {e}"),
    })
}

// UniFFI futures are polled by Swift, not tokio, so each call needs its own runtime.
fn block_on<T>(fut: impl Future<Output = Result<T, AlloyError>>) -> Result<T, AlloyError> {
    tokio::runtime::Runtime::new().map_err(provider_err)?.block_on(fut)
}

fn parse_url(url: &str) -> Result<Url, AlloyError> {
    url.parse::<Url>().map_err(|e| AlloyError::UrlError {
        message: e.to_string(),
    })
}

fn parse_address(address: &str) -> Result<Address, AlloyError> {
    Address::from_str(address).map_err(|e| AlloyError::AddressError {
        message: e.to_string(),
    })
}

fn provider_err(e: impl std::fmt::Display) -> AlloyError {
    AlloyError::ProviderError {
        message: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    const BUYER: &str = "test test test test test test test test test test test junk";
    const SELLER: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const RPC: &str = "http://127.0.0.1:8545";

    fn run<T>(fut: impl Future<Output = T>) -> T {
        match pin!(fut).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("future did not complete synchronously"),
        }
    }

    #[test]
    fn terms_hash_is_keccak_and_zero_when_empty() {
        assert_eq!(terms_hash(""), B256::ZERO.to_string());
        assert_eq!(
            terms_hash("abc"),
            "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn invite_key_round_trips_through_the_link() {
        let invite = generate_invite_key();
        assert_eq!(invite_key_address(&invite.private_key).unwrap(), invite.address);
        assert_ne!(generate_invite_key().address, invite.address);
        assert!(invite_key_address("not a key").is_err());
    }

    #[test]
    #[ignore]
    // Needs anvil with Escrow deployed: ESCROW_CONTRACT=0x... cargo test -- --ignored
    fn full_flow_on_anvil() {
        let contract = std::env::var("ESCROW_CONTRACT")
            .unwrap_or_else(|_| "0x5FbDB2315678afecb367f032d93F642f64180aa3".into());
        let c = contract.as_str();
        let seller = run(crate::derive_address_from_mnemonic(SELLER)).unwrap();
        let gas_money = "1000000000000000001";
        let before: U256 = run(get_balance(RPC, &seller)).unwrap().parse().unwrap();
        run(transfer_eth(BUYER, RPC, &seller, gas_money)).unwrap();
        let after: U256 = run(get_balance(RPC, &seller)).unwrap().parse().unwrap();
        assert_eq!(after - before, U256::from_str(gas_money).unwrap());

        let amount = "500000000000000000";
        let invite = generate_invite_key();
        let terms = terms_hash("MacBook Pro 14, used");
        let id = run(create_offer(SELLER, RPC, c, amount, &invite.address, &terms)).unwrap();
        let info = run(get_escrow(RPC, c, id)).unwrap();
        assert_eq!(info.state, EscrowState::Created);
        assert_eq!(info.amount_wei, amount);
        assert_eq!(info.seller, seller);
        assert!(info.buyer.is_none());
        assert!(info.ship_deadline.is_none());
        assert_eq!(info.invite_signer, invite.address);
        assert_eq!(info.terms_hash, terms);

        let wrong_key = generate_invite_key().private_key;
        let err = run(fund_escrow(BUYER, RPC, c, id, &wrong_key)).unwrap_err();
        assert!(err.to_string().contains("invalid invite"), "{err}");

        run(fund_escrow(BUYER, RPC, c, id, &invite.private_key)).unwrap();
        let info = run(get_escrow(RPC, c, id)).unwrap();
        assert_eq!(info.state, EscrowState::Funded);
        assert!(info.buyer.is_some());
        assert!(info.ship_deadline.is_some());
        run(escrow_action(SELLER, RPC, c, EscrowAction::MarkShipped, id)).unwrap();

        let err = run(escrow_action(SELLER, RPC, c, EscrowAction::ConfirmReceipt, id)).unwrap_err();
        assert!(err.to_string().contains("only buyer can confirm"), "{err}");

        run(escrow_action(BUYER, RPC, c, EscrowAction::ConfirmReceipt, id)).unwrap();
        let info = run(get_escrow(RPC, c, id)).unwrap();
        assert_eq!(info.state, EscrowState::Completed);

        let owed: U256 = run(pending_withdrawal(RPC, c, &seller)).unwrap().parse().unwrap();
        assert!(owed >= U256::from_str(amount).unwrap());
        let before: U256 = run(get_balance(RPC, &seller)).unwrap().parse().unwrap();
        run(withdraw(SELLER, RPC, c)).unwrap();
        let after: U256 = run(get_balance(RPC, &seller)).unwrap().parse().unwrap();
        assert!(after > before);
        assert_eq!(run(pending_withdrawal(RPC, c, &seller)).unwrap(), "0");

        let mine = run(list_escrows_for(RPC, c, &seller)).unwrap();
        assert!(mine.iter().any(|e| e.id == id && e.state == EscrowState::Completed));

        let unpaid = run(create_offer(SELLER, RPC, c, amount, &invite.address, &terms)).unwrap();
        run(escrow_action(SELLER, RPC, c, EscrowAction::Cancel, unpaid)).unwrap();
        assert_eq!(run(get_escrow(RPC, c, unpaid)).unwrap().state, EscrowState::Cancelled);

        assert!(run(get_escrow(RPC, c, u64::MAX)).is_err());
    }
}
