package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

type consensusSlot struct {
	ParentBeaconRoot common.Hash
	PrevRandao       common.Hash
	Slot             uint64
	Timestamp        uint64
}

type fundingCall struct {
	Data      hexutil.Bytes
	AmountETH uint64
}

type consensusContext struct {
	FundingCalls        []fundingCall
	NestedLegacy        bool
	FullParent          bool
	BuilderRegistration hexutil.Bytes
	Slots               []consensusSlot
	Registrar           common.Address
	Registrations       []hexutil.Bytes
	SurvivingKeys       []hexutil.Bytes
	UnknownKey          hexutil.Bytes
}

type prefixWitness struct {
	AccessList   hexutil.Bytes
	Genesis      hexutil.Bytes
	Block        hexutil.Bytes
	Parent       common.Hash
	StateRoot    common.Hash
	ReceiptsRoot common.Hash
	RequestsHash *common.Hash
	BALHash      *common.Hash
	Receipts     hexutil.Bytes
	Requests     []hexutil.Bytes
}

func TestOfflineMigrationParentPrefix(t *testing.T) {
	output := os.Getenv("PAIRED_HISTORY_OUTPUT")
	if output == "" {
		t.Fatal("set PAIRED_HISTORY_OUTPUT to a fresh output directory")
	}
	if err := os.Mkdir(output, 0700); err != nil {
		t.Fatal(err)
	}
	slots := []uint64{1, 32, 33}
	var context *consensusContext
	if path := os.Getenv("PAIRED_HISTORY_CONTEXT"); path != "" {
		input, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(input, &context); err != nil || context == nil {
			t.Fatalf("invalid consensus context: %v", err)
		}
		if context.FullParent {
			slots = []uint64{1, 31, 32, 33}
		}
		if len(context.Slots) == 0 || len(context.Slots) > len(slots) {
			t.Fatal("invalid number of consensus slots")
		}
		for index, slot := range context.Slots {
			if slot.Slot != slots[index] || slot.Timestamp != 1798135200+slot.Slot*6 {
				t.Fatal("consensus context outside the private slot schedule")
			}
		}
	}

	fixture := loadRegistryReplay(t)
	config := params.AllDevChainProtocolChanges
	configCopy := *config
	configCopy.ChainID = big.NewInt(20261224022)
	configCopy.DepositContractAddress = params.MainnetChainConfig.DepositContractAddress
	configCopy.RegistryDeposit = &params.RegistryDepositFixture{
		CoverageStart: 1, Cutoff: uint64(len(slots) - 1), SurvivingKeys: fixture.Activation.Keys,
	}
	// Deterministic public test identity. Never fund this address on a shared network.
	key, err := crypto.ToECDSA(crypto.Keccak256([]byte("paired history public EL test identity")))
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	if context != nil {
		if sender != context.Registrar || len(context.Registrations) == 0 || len(context.SurvivingKeys) == 0 || len(context.UnknownKey) != 40 {
			t.Fatal("invalid private registration signer or empty batch")
		}
		if len(context.BuilderRegistration) != 2352 {
			t.Fatal("invalid private builder registration calldata")
		}
		for _, registration := range context.Registrations {
			if len(registration) != 2394 {
				t.Fatal("invalid private registration calldata")
			}
		}
		configCopy.RegistryDeposit.SurvivingKeys = context.SurvivingKeys
	}
	fixture.Allocation[sender] = types.Account{
		Balance: new(big.Int).Exp(big.NewInt(10), big.NewInt(30), nil),
	}
	signer := types.LatestSigner(&configCopy)
	transactions := make([][]*types.Transaction, len(slots))
	cutoffIndex := len(slots) - 2
	registrationReplaced := false
	var nonce uint64
	nestedTargets := make(map[int]common.Address)
	for index := range transactions {
		row := index
		if cutoffIndex == 2 && index >= 2 {
			row--
		}
		for _, raw := range fixture.Blocks[row].Transactions {
			var tx types.Transaction
			if err := tx.UnmarshalBinary(raw); err != nil {
				t.Fatal(err)
			}
			if tx.Type() != types.LegacyTxType {
				t.Fatalf("unsupported fixture transaction type %d", tx.Type())
			}
			if cutoffIndex == 2 && index == 1 &&
				(tx.To() == nil || (*tx.To() != params.ValidatorPQRegistrationAddress &&
					*tx.To() != params.BuilderPQRegistrationAddress)) {
				continue
			}
			calls := []hexutil.Bytes{tx.Data()}
			if context != nil && row < 2 && tx.To() != nil {
				switch *tx.To() {
				case params.ValidatorPQRegistrationAddress:
					if len(tx.Data()) == 2394 {
						calls = context.Registrations[:1]
						if index == 0 {
							if registrationReplaced {
								t.Fatal("multiple fixture validator registrations")
							}
							calls = context.Registrations
							registrationReplaced = true
						}
					}
				case params.BuilderPQRegistrationAddress:
					if len(tx.Data()) == 2352 {
						calls = []hexutil.Bytes{context.BuilderRegistration}
					}
				}
			}
			if context != nil && row > 0 && tx.To() != nil &&
				*tx.To() == credentialDepositAddress && len(tx.Data()) == 49 && tx.Data()[0] == 1 {
				topup := append([]byte(nil), tx.Data()...)
				copy(topup[1:41], context.SurvivingKeys[0])
				calls = []hexutil.Bytes{topup}
				if row == 2 {
					unknownTopup := append([]byte(nil), topup...)
					copy(unknownTopup[1:41], context.UnknownKey)
					calls = append(calls, unknownTopup)
				}
			}
			for _, data := range calls {
				to, gas := tx.To(), tx.Gas()
				if context != nil && context.NestedLegacy && index == cutoffIndex && to != nil &&
					(*to == configCopy.DepositContractAddress || *to == params.ValidatorPQRegistrationAddress ||
						*to == params.BuilderPQRegistrationAddress) {
					wrapper := crypto.CreateAddress(sender, nonce)
					deployment, err := types.SignNewTx(key, signer, &types.LegacyTx{
						Nonce: nonce, Gas: 1_000_000, GasPrice: tx.GasPrice(), Data: legacyWrapperInit(*to),
					})
					if err != nil {
						t.Fatal(err)
					}
					transactions[index] = append(transactions[index], deployment)
					nonce++
					nestedTargets[len(transactions[index])] = *to
					to, gas = &wrapper, gas+50_000
				}
				signed, err := types.SignNewTx(key, signer, &types.LegacyTx{
					Nonce: nonce, To: to, Gas: gas, GasPrice: tx.GasPrice(),
					Value: tx.Value(), Data: data,
				})
				if err != nil {
					t.Fatal(err)
				}
				transactions[index] = append(transactions[index], signed)
				nonce++
			}
		}
		if context != nil && row == 2 {
			for _, call := range context.FundingCalls {
				tx, err := types.SignNewTx(key, signer, &types.LegacyTx{
					Nonce: nonce, To: &credentialDepositAddress, Gas: 3_000_000,
					GasPrice: big.NewInt(1_000_000_000),
					Value:    new(big.Int).Mul(new(big.Int).SetUint64(call.AmountETH), big.NewInt(1_000_000_000_000_000_000)),
					Data:     call.Data,
				})
				if err != nil {
					t.Fatal(err)
				}
				transactions[index] = append(transactions[index], tx)
				nonce++
			}
		}
	}

	if context != nil && !registrationReplaced {
		t.Fatal("fixture registration transaction missing")
	}

	encode := func(value any) []byte {
		t.Helper()
		result, err := rlp.EncodeToBytes(value)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(output, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	parse := func(input []byte) *Genesis {
		t.Helper()
		var genesis Genesis
		if err := json.Unmarshal(input, &genesis); err != nil {
			t.Fatal(err)
		}
		if err := genesis.Config.CheckConfigForkOrder(); err != nil {
			t.Fatal(err)
		}
		return &genesis
	}
	requestsByBlock := make([][]hexutil.Bytes, len(transactions))
	generate := func(index int, block *BlockGen) {
		if context != nil && index < len(context.Slots) {
			slot := context.Slots[index]
			block.OffsetTime(int64(slot.Timestamp) - int64(block.Timestamp()))
			block.SetParentBeaconRoot(slot.ParentBeaconRoot)
			block.header.MixDigest = slot.PrevRandao
			block.header.SlotNumber = &slot.Slot
		}

		block.SetPoS()
		for _, tx := range transactions[index] {
			block.AddTx(tx)
		}
		requestsByBlock[index] = nil
		for _, request := range block.ConsensusLayerRequests() {
			requestsByBlock[index] = append(requestsByBlock[index], request)
		}
	}
	engine := beacon.New(ethash.NewFaker())
	capture := func(chain *BlockChain, block *types.Block, requests []hexutil.Bytes) prefixWitness {
		return prefixWitness{
			AccessList: encode(block.AccessList()),
			Genesis:    encode(chain.Genesis()), Block: encode(block), Parent: block.Hash(),
			StateRoot: block.Root(), ReceiptsRoot: block.ReceiptHash(),
			RequestsHash: block.RequestsHash(), BALHash: block.Header().BlockAccessListHash,
			Receipts: encode(chain.GetReceiptsByHash(block.Hash())), Requests: requests,
		}
	}
	writeWitness := func(name string, witness prefixWitness) {
		t.Helper()
		result, err := json.Marshal(witness)
		if err != nil {
			t.Fatal(err)
		}
		write(name, result)
	}
	var first []prefixWitness
	var firstConfig *Genesis
	for index, label := range []string{"candidate", "sealed"} {
		if index == 1 {
			configCopy.RegistryDeposit.MigrationParent = first[len(first)-1].Parent
		}
		input, err := json.Marshal(&Genesis{
			Config: &configCopy, Alloc: fixture.Allocation, Timestamp: 1798135200,
			GasLimit: fixture.Blocks[0].GasLimit, BaseFee: big.NewInt(1), Difficulty: big.NewInt(0),
		})
		if err != nil {
			t.Fatal(err)
		}
		// Both clients receive the same JSON bytes. Their independently
		// named private extensions carry the same policy fields.
		var shared map[string]json.RawMessage
		if err := json.Unmarshal(input, &shared); err != nil {
			t.Fatal(err)
		}
		var configFields map[string]json.RawMessage
		if err := json.Unmarshal(shared["config"], &configFields); err != nil {
			t.Fatal(err)
		}
		configFields["registryDepositFixture"], err = json.Marshal(map[string]any{
			"coverage_start_block":  configCopy.RegistryDeposit.CoverageStart,
			"cutoff_block":          configCopy.RegistryDeposit.Cutoff,
			"migration_parent_hash": configCopy.RegistryDeposit.MigrationParent,
			"surviving_keys":        configCopy.RegistryDeposit.SurvivingKeys,
		})
		if err != nil {
			t.Fatal(err)
		}
		shared["config"], err = json.Marshal(configFields)
		if err != nil {
			t.Fatal(err)
		}
		input, err = json.Marshal(shared)
		if err != nil {
			t.Fatal(err)
		}
		write(label+"-genesis.json", input)
		genesis := parse(input)
		db, blocks, receipts := GenerateChainWithGenesis(genesis, engine, cutoffIndex, generate)
		defer db.Close()
		prefix := blocks[len(blocks)-1]

		freshDB := rawdb.NewMemoryDatabase()
		defer freshDB.Close()
		chain, err := NewBlockChain(freshDB, genesis, engine, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer chain.Stop()
		if _, err := chain.InsertChain(blocks); err != nil {
			t.Fatal(err)
		}
		if chain.CurrentBlock().Hash() != prefix.Hash() {
			t.Fatal("prefix import did not reach generated parent")
		}
		witnesses := make([]prefixWitness, len(blocks))
		for i, block := range blocks {
			witness := capture(chain, block, requestsByBlock[i])
			requests := make([][]byte, len(witness.Requests))
			for j, request := range witness.Requests {
				requests[j] = request
			}
			if len(requests) == 0 || witness.RequestsHash == nil || types.CalcRequestsHash(requests) != *witness.RequestsHash {
				t.Fatal("missing or inconsistent historical request bytes")
			}
			if !reflect.DeepEqual(encode(receipts[i]), []byte(witness.Receipts)) {
				t.Fatal("generated and imported receipts differ")
			}
			witnesses[i] = witness
		}
		names := []string{"prefix", "heze-parent"}
		if index == 0 {
			if context != nil {
				for i, witness := range witnesses {
					writeWitness("candidate-"+names[i]+".json", witness)
				}
			}
			first, firstConfig = witnesses, genesis
			continue
		}
		parsedParent := genesis.Config.RegistryDeposit.MigrationParent
		genesis.Config.RegistryDeposit.MigrationParent = firstConfig.Config.RegistryDeposit.MigrationParent
		if !reflect.DeepEqual(firstConfig, genesis) || !reflect.DeepEqual(first, witnesses) || parsedParent != prefix.Hash() {
			t.Fatal("sealing changed decoded settings or prefix commitments")
		}
		genesis.Config.RegistryDeposit.MigrationParent = parsedParent
		rest, _ := GenerateChain(genesis.Config, prefix, engine, db, 2, func(i int, block *BlockGen) {
			generate(i+cutoffIndex, block)
		})
		if _, err := chain.InsertChain(rest); err != nil {
			t.Fatal(err)
		}
		badDB := rawdb.NewMemoryDatabase()
		defer badDB.Close()
		badChain, err := NewBlockChain(badDB, firstConfig, engine, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer badChain.Stop()
		if _, err := badChain.InsertChain(blocks); err != nil {
			t.Fatal(err)
		}
		if _, err := badChain.InsertChain(rest[:1]); err == nil || !strings.Contains(err.Error(), "unexpected registry migration parent") {
			t.Fatalf("unsealed config must reject cutoff by parent equality: %v", err)
		}
		if context != nil && len(context.Slots) == len(slots) {
			checkRejectedEL(t, genesis, engine, blocks[0], rest[0])
		}
		var history []byte
		for i, witness := range witnesses {
			writeWitness(names[i]+".json", witness)
			write(names[i]+".rlp", witness.Block)
			history = append(history, witness.Block...)
		}
		if context != nil {
			writeWitness("cutoff.json", capture(chain, rest[0], requestsByBlock[cutoffIndex]))
			writeWitness("next.json", capture(chain, rest[1], requestsByBlock[cutoffIndex+1]))
		}
		write("cutoff.rlp", encode(rest[0]))
		write("next.rlp", encode(rest[1]))
		write("history.rlp", append(append(history, encode(rest[0])...), encode(rest[1])...))
		if context != nil {
			cutoffReceipts := chain.GetReceiptsByHash(rest[0].Hash())
			nextReceipts := chain.GetReceiptsByHash(rest[1].Hash())
			if context.NestedLegacy {
				checkNestedLegacy(t, chain, prefix, rest[0], nestedTargets, cutoffReceipts)
			}
			checkRegistryBoundary(t, chain, prefix, rest[0], requestsByBlock[cutoffIndex-1], requestsByBlock[cutoffIndex])
			if cutoffReceipts[0].Status != types.ReceiptStatusFailed ||
				nextReceipts[0].Status != types.ReceiptStatusSuccessful ||
				nextReceipts[1].Status != types.ReceiptStatusSuccessful {
				t.Fatal("funding must fail at cutoff and both paid top-ups must succeed in the next block")
			}
		}
		if mustRegistryState(t, chain, prefix).GetState(credentialDepositAddress, common.Hash{}) != inhibitedDepositWord {
			t.Fatal("prefix must leave deposit inhibited")
		}
		if mustRegistryState(t, chain, rest[0]).GetState(credentialDepositAddress, common.Hash{}) == inhibitedDepositWord {
			t.Fatal("cutoff must enable deposit")
		}
		paidRequests := 0
		for _, request := range requestsByBlock[cutoffIndex+1] {
			if len(request) > 1 && (request[0] == 0x09 || request[0] == 0x0a) {
				paidRequests++
			}
		}
		if paidRequests == 0 {
			t.Fatalf("next block needs a funding request, got %d", paidRequests)
		}
		var fundingSlots []common.Hash
		if context != nil && len(context.FundingCalls) > 0 {
			fundingSlots = checkDepositLifecycle(t, chain, prefix, rest[0], rest[1], context.FundingCalls, requestsByBlock[cutoffIndex+1])
		}
		if err := chain.SetHead(prefix.NumberU64()); err != nil {
			t.Fatal(err)
		}
		if chain.CurrentBlock().Hash() != prefix.Hash() {
			t.Fatal("rollback must restore the sealed parent")
		}
		for _, slot := range fundingSlots {
			if mustRegistryState(t, chain, prefix).GetState(registryAddress, slot) != (common.Hash{}) {
				t.Fatal("rollback retained deposit registry writes")
			}
		}
		if _, err := chain.InsertChain(rest); err != nil {
			t.Fatal(err)
		}
		if len(fundingSlots) > 0 {
			checkDepositLifecycle(t, chain, prefix, rest[0], rest[1], context.FundingCalls, requestsByBlock[cutoffIndex+1])
		}
		if chain.CurrentBlock().Hash() != rest[1].Hash() {
			t.Fatal("reimport must restore the next block")
		}
		t.Logf("genesis %s parent %s state %s receipts %s requests %v BAL %v cutoff %s next %s", chain.Genesis().Hash(), prefix.Hash(), prefix.Root(), prefix.ReceiptHash(), prefix.RequestsHash(), prefix.BlockAccessListHash(), rest[0].Hash(), rest[1].Hash())
	}
}

// Check the ordinary importer with a fresh canonical genesis for each failure.
func checkRejectedEL(t *testing.T, genesis *Genesis, engine consensus.Engine, prefix, cutoff *types.Block) {
	t.Helper()
	badRoot := prefix.Header()
	badRoot.Root[0] ^= 1
	body := prefix.Body()
	tx := body.Transactions[0]
	body.Transactions = append([]*types.Transaction(nil), body.Transactions...)
	body.Transactions[0] = types.NewTx(&types.LegacyTx{
		Nonce: tx.Nonce(), To: tx.To(), Gas: tx.Gas(), GasPrice: tx.GasPrice(),
		Value: tx.Value(), Data: tx.Data(),
	})
	badSignature := prefix.Header()
	badSignature.TxHash = types.DeriveSha(types.Transactions(body.Transactions), trie.NewStackTrie(nil))

	for _, test := range []struct {
		name      string
		block     *types.Block
		rejection string
	}{
		{"missing execution history", cutoff, "unknown ancestor"},
		{"altered state root", prefix.WithSeal(badRoot), "invalid merkle root"},
		{"invalid transaction signature", prefix.WithSeal(badSignature).WithBody(*body), types.ErrInvalidSig.Error()},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			chain, err := NewBlockChain(db, genesis, engine, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer chain.Stop()
			if _, err := chain.InsertChain([]*types.Block{test.block}); err == nil ||
				!strings.Contains(err.Error(), test.rejection) {
				t.Fatalf("expected %q, got %v", test.rejection, err)
			}
			if chain.CurrentBlock().Hash() != chain.Genesis().Hash() {
				t.Fatal("rejected block advanced the head")
			}
		})
	}
}

// Deploy the forwarding runtime using an ordinary signed creation transaction.
func legacyWrapperInit(target common.Address) []byte {
	code := common.FromHex("365f5f375f5f365f3473")
	code = append(code, target[:]...)
	revertOffset := byte(len(code) + 7)
	code = append(code, 0x5a, 0xf1, 0x15, 0x60, revertOffset, 0x57, 0x00, 0x5b, 0x5f, 0x5f, 0xfd)
	// PUSH1 size, PUSH1 offset, PUSH0, CODECOPY, PUSH1 size, PUSH0, RETURN.
	size := byte(len(code))
	return append([]byte{0x60, size, 0x60, 10, 0x5f, 0x39, 0x60, size, 0x5f, 0xf3}, code...)
}

func checkNestedLegacy(t *testing.T, chain *BlockChain, parent, cutoff *types.Block, targets map[int]common.Address, receipts types.Receipts) {
	t.Helper()
	if len(targets) != 3 {
		t.Fatalf("expected three nested legacy calls, got %d", len(targets))
	}
	before, after := mustRegistryState(t, chain, parent), mustRegistryState(t, chain, cutoff)
	var logs []*types.Log
	for index, target := range targets {
		tx := cutoff.Transactions()[index]
		if receipts[index-1].Status != types.ReceiptStatusSuccessful ||
			receipts[index].Status != types.ReceiptStatusSuccessful ||
			receipts[index-1].ContractAddress != *tx.To() {
			t.Fatalf("nested legacy target %s: creation status %d, call status %d, got wrapper %s want %s", target, receipts[index-1].Status, receipts[index].Status, receipts[index-1].ContractAddress, *tx.To())
		}
		paid := new(big.Int).Sub(after.GetBalance(target).ToBig(), before.GetBalance(target).ToBig())
		if paid.Cmp(tx.Value()) != 0 {
			t.Fatalf("incorrect nested payment at %s", target)
		}
		logs = append(logs, receipts[index].Logs...)
	}
	var deposits [][]byte
	if err := ParseDepositLogs(&deposits, logs, chain.Config()); err != nil || len(deposits) != 1 {
		t.Fatalf("expected one legacy deposit log from nested execution, got %d: %v", len(deposits), err)
	}
	t.Log("verified signed nested deposit and registration calls at cutoff")
}

func checkRegistryBoundary(t *testing.T, chain *BlockChain, prefix, cutoff *types.Block, historical, retired []hexutil.Bytes) {
	t.Helper()
	parentState := mustRegistryState(t, chain, prefix)
	cutoffState := mustRegistryState(t, chain, cutoff)
	one := common.Hash{31: 1}
	headSlot, tailSlot := common.Hash{31: 2}, common.Hash{31: 3}
	grantSlot := func(writer common.Address) common.Hash {
		return crypto.Keccak256Hash(common.LeftPadBytes(writer[:], 32), one[:])
	}
	systemGrant := grantSlot(params.SystemAddress)
	depositGrant := grantSlot(credentialDepositAddress)
	if parentState.GetState(registryAddress, systemGrant) != one ||
		parentState.GetState(registryAddress, depositGrant) != (common.Hash{}) ||
		cutoffState.GetState(registryAddress, systemGrant) != (common.Hash{}) ||
		cutoffState.GetState(registryAddress, depositGrant) != one {
		t.Fatal("registry writer grants did not follow the coverage and cutoff schedule")
	}
	if len(historical) != 2 || historical[0][0] != 5 || historical[1][0] != 6 {
		t.Fatal("expected both stock registration batches during coverage")
	}
	if len(retired) != 0 {
		t.Fatal("cutoff must not extract legacy deposits or dequeue legacy registrations")
	}
	for _, address := range []common.Address{params.ValidatorPQRegistrationAddress, params.BuilderPQRegistrationAddress} {
		oldTail := parentState.GetState(address, tailSlot).Big()
		expectedTail := new(big.Int).Add(oldTail, common.Big1)
		if cutoffState.GetState(address, tailSlot).Big().Cmp(expectedTail) != 0 ||
			cutoffState.GetState(address, headSlot) != parentState.GetState(address, headSlot) {
			t.Fatalf("cutoff did not retain the registration enqueued at %s", address)
		}
	}
	zero := common.Hash{}
	records := historical[0][1:]
	for offset := 0; offset < len(records); offset += validatorRegistrationWidth {
		record := records[offset : offset+validatorRegistrationWidth]
		key := record[validatorKeyOffset : validatorKeyOffset+40]
		valueKey := crypto.Keccak256Hash(occupancyDomain, key)
		slot := crypto.Keccak256Hash(valueKey[:], zero[:])
		expected := one
		if common.Hash(key[:32]) == zero {
			expected = zero
		}
		if parentState.GetState(registryAddress, slot) != expected {
			t.Fatal("historical registry occupancy differs from eligible requests")
		}
	}
}

type verifiedELPayload struct {
	CaseID       string          `json:"case_id"`
	Slot         uint64          `json:"slot"`
	Block        common.Hash     `json:"block_hash"`
	Parent       common.Hash     `json:"parent_hash"`
	Beacon       common.Hash     `json:"parent_beacon_block_root"`
	State        common.Hash     `json:"state_root"`
	Receipt      common.Hash     `json:"receipts_root"`
	Requests     []hexutil.Bytes `json:"execution_requests"`
	RequestsHash common.Hash     `json:"execution_requests_hash"`
	BAL          hexutil.Bytes   `json:"block_access_list"`
	BALHash      common.Hash     `json:"block_access_list_hash"`
	RLPHash      string          `json:"block_rlp_sha256"`
	WitnessHash  string          `json:"witness_json_sha256"`
}

// TestOfflineVerifiedELRecords verifies supplied blocks through the existing
// state processor, validator and importer. It does not regenerate a history.
func TestOfflineVerifiedELRecords(t *testing.T) {
	input, output := os.Getenv("PAIRED_HISTORY_INPUT"), os.Getenv("PAIRED_HISTORY_OUTPUT")
	if input == "" || output == "" {
		t.Fatal("set PAIRED_HISTORY_INPUT and PAIRED_HISTORY_OUTPUT")
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(input, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	rawGenesis := read("sealed-genesis.json")
	var genesis Genesis
	if err := json.Unmarshal(rawGenesis, &genesis); err != nil {
		t.Fatal(err)
	}
	if genesis.Config == nil || genesis.Config.RegistryDeposit == nil {
		t.Fatal("registry deposit seal missing from genesis")
	}
	fixture := genesis.Config.RegistryDeposit
	if fixture.MigrationParent == (common.Hash{}) {
		t.Fatal("migration parent is unsealed")
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	engine := beacon.New(ethash.NewFaker())
	chain, err := NewBlockChain(db, &genesis, engine, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	processor := NewStateProcessor(chain)
	validator := NewBlockValidator(chain.Config(), chain)
	records := make([]verifiedELPayload, 0, 3)
	parent := chain.Genesis()
	rawCanonicalGenesis, err := rlp.EncodeToBytes(parent)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"prefix", "cutoff", "next"}
	if fixture.Cutoff == 3 {
		names = []string{"prefix", "heze-parent", "cutoff", "next"}
	}
	if os.Getenv("PAIRED_HISTORY_VERIFY_CAP_EXTENSION") == "1" {
		names = append(names, "cap-full", "cap-reset")
	}
	for _, name := range names {
		rawBlock, rawWitness := read(name+".rlp"), read(name+".json")
		var block types.Block
		if err := rlp.DecodeBytes(rawBlock, &block); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var witness prefixWitness
		if err := json.Unmarshal(rawWitness, &witness); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if block.Difficulty().Sign() != 0 {
			t.Fatalf("%s: only proof-of-stake blocks are supported", name)
		}
		if block.ParentHash() != parent.Hash() || block.NumberU64() != parent.NumberU64()+1 {
			t.Fatalf("%s: missing execution parent", name)
		}
		if name == "cutoff" {
			if block.NumberU64() != fixture.Cutoff {
				t.Fatalf("%s: block number does not match the configured cutoff", name)
			}
			if parent.Hash() != fixture.MigrationParent {
				t.Fatalf("%s: unexpected fixture migration parent", name)
			}
		}
		state, err := chain.StateAtForkBoundary(parent.Header(), block.Header())
		if err != nil {
			t.Fatal(err)
		}
		result, err := processor.Process(t.Context(), &block, state, nil, nil, vm.Config{}, nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := validator.ValidateState(&block, state, result, false, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		accessList, balHash := result.encodedAccessList()
		rawBAL, err := rlp.EncodeToBytes(accessList)
		if err != nil {
			t.Fatal(err)
		}
		rawReceipts, err := rlp.EncodeToBytes(result.Receipts)
		if err != nil {
			t.Fatal(err)
		}
		requests := make([]hexutil.Bytes, len(result.Requests))
		for i, request := range result.Requests {
			requests[i] = request
		}
		requestHash := types.CalcRequestsHash(result.Requests)
		header := block.Header()
		if !bytes.Equal(rawCanonicalGenesis, witness.Genesis) {
			t.Fatalf("%s: witness genesis does not match the sealed configuration", name)
		}
		if !bytes.Equal(rawBlock, witness.Block) || block.Hash() != witness.Parent ||
			block.Root() != witness.StateRoot || block.ReceiptHash() != witness.ReceiptsRoot ||
			!bytes.Equal(rawReceipts, witness.Receipts) || !bytes.Equal(rawBAL, witness.AccessList) ||
			witness.BALHash == nil || *witness.BALHash != balHash ||
			witness.RequestsHash == nil || *witness.RequestsHash != requestHash ||
			len(requests) != len(witness.Requests) || header.ParentBeaconRoot == nil || header.SlotNumber == nil {
			t.Fatalf("%s: witness does not match normal EL execution", name)
		}
		for i, request := range requests {
			if !bytes.Equal(request, witness.Requests[i]) {
				t.Fatalf("%s: request %d differs from normal EL execution", name, i)
			}
		}
		if _, err := chain.InsertChain([]*types.Block{&block}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if chain.CurrentBlock().Hash() != block.Hash() {
			t.Fatalf("%s: verified block did not become canonical", name)
		}
		records = append(records, verifiedELPayload{
			CaseID: name, Slot: *header.SlotNumber, Block: block.Hash(), Parent: parent.Hash(),
			Beacon: *header.ParentBeaconRoot, State: block.Root(), Receipt: block.ReceiptHash(),
			Requests: requests, RequestsHash: requestHash, BAL: rawBAL, BALHash: balHash,
			RLPHash: digest(rawBlock), WitnessHash: digest(rawWitness),
		})
		parent = &block
	}
	if path := os.Getenv("PAIRED_HISTORY_COMPETING_NEXT_RLP"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		checkCompetingFundingBlock(t, chain, parent, records[len(records)-1].Requests, raw)
	}

	if path := os.Getenv("PAIRED_HISTORY_DEPOSIT_CAP_INPUT"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var deposits []hexutil.Bytes
		if err := json.Unmarshal(raw, &deposits); err != nil || len(deposits) != 33 {
			t.Fatalf("expected 33 signed deposit call inputs: %v", err)
		}
		var slots []consensusSlot
		if path := os.Getenv("PAIRED_HISTORY_CAP_CONTEXT"); path != "" {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &slots); err != nil || len(slots) < 1 || len(slots) > 2 {
				t.Fatalf("invalid cap alignment context: %v", err)
			}
			for i, slot := range slots {
				if slot.Slot != 34+uint64(i) || slot.Timestamp != 1798135200+slot.Slot*6 ||
					slot.ParentBeaconRoot == (common.Hash{}) {
					t.Fatal("cap alignment context outside the private schedule")
				}
			}
		}
		checkFundingCaps(t, db, chain, engine, parent, deposits, slots, filepath.Dir(output))
	} else if os.Getenv("PAIRED_HISTORY_CHECK_TOPUP_CAP") == "1" {
		checkFundingCaps(t, db, chain, engine, parent, nil, nil, "")
	}
	data, err := json.MarshalIndent(struct {
		Client          string              `json:"client"`
		Revision        string              `json:"revision"`
		Genesis         common.Hash         `json:"execution_genesis_hash"`
		GenesisFile     string              `json:"sealed_genesis_sha256"`
		MigrationParent common.Hash         `json:"migration_parent"`
		ChainID         *big.Int            `json:"chain_id"`
		Records         []verifiedELPayload `json:"records"`
	}{
		Client: "geth", Revision: "7279a34ee43a4ab3c4243eabe5be548226149acf",
		Genesis: chain.Genesis().Hash(), GenesisFile: digest(rawGenesis),
		MigrationParent: fixture.MigrationParent, ChainID: genesis.Config.ChainID, Records: records,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

// Exercise the accepted runtime on an EL-only extension of the sealed corpus.
func checkFundingCaps(t *testing.T, db ethdb.Database, chain *BlockChain, engine consensus.Engine, parent *types.Block, deposits []hexutil.Bytes, slots []consensusSlot, output string) {
	t.Helper()
	const cap = 32
	if len(parent.Transactions()) == 0 {
		t.Fatal("next block lacks the known top-up")
	}
	template := parent.Transactions()[0]
	data := template.Data()
	if template.To() == nil || *template.To() != credentialDepositAddress ||
		len(data) != 49 || data[0] != 1 || template.Value().Cmp(big.NewInt(1_000_000_000)) != 0 {
		t.Fatal("expected the accepted one-Gwei top-up template")
	}
	depositValue := new(big.Int).Mul(big.NewInt(32), big.NewInt(1_000_000_000_000_000_000))
	key, err := crypto.ToECDSA(crypto.Keccak256([]byte("paired history public EL test identity")))
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	if err := chain.TrieDB().Commit(parent.Root(), false); err != nil {
		t.Fatal(err)
	}

	admittedCalls := [2]int{cap, 1}
	attemptedCalls := [2]int{cap + 1, 1}
	depositCalls := [2][]hexutil.Bytes{}
	if len(deposits) != 0 {
		depositCalls = [2][]hexutil.Bytes{deposits, deposits[cap:]}
	}
	var requests [2][]hexutil.Bytes
	blocks, _ := GenerateChain(chain.Config(), parent, engine, db, 2, func(index int, block *BlockGen) {
		if index < len(slots) {
			slot := slots[index]
			block.OffsetTime(int64(slot.Timestamp) - int64(block.Timestamp()))
			block.SetParentBeaconRoot(slot.ParentBeaconRoot)
			block.header.MixDigest = slot.PrevRandao
			block.header.SlotNumber = &slot.Slot
		} else if len(deposits) != 0 {
			slot := *parent.Header().SlotNumber + uint64(index+1)
			block.header.SlotNumber = &slot
		}
		block.SetPoS()
		add := func(data []byte, value *big.Int, gas uint64) {
			tx, err := types.SignNewTx(key, block.Signer(), &types.LegacyTx{
				Nonce: block.TxNonce(sender), To: template.To(), Gas: gas,
				GasPrice: template.GasPrice(), Value: value, Data: data,
			})
			if err != nil {
				t.Fatal(err)
			}
			block.AddTx(tx)
		}
		for _, call := range depositCalls[index] {
			if len(call) <= 129 || call[0] != 0 {
				t.Fatal("invalid direct deposit calldata")
			}
			add(call, depositValue, 3_000_000)
		}
		for i := 0; i < attemptedCalls[index]; i++ {
			add(data, template.Value(), template.Gas())
		}
		for _, request := range block.ConsensusLayerRequests() {
			requests[index] = append(requests[index], request)
		}
		topups := append([]byte{0x0a}, bytes.Repeat(data[1:], admittedCalls[index])...)
		expected := []hexutil.Bytes{topups}
		if len(depositCalls[index]) != 0 {
			batch := []byte{0x09}
			for _, call := range depositCalls[index][:admittedCalls[index]] {
				batch = append(batch, call[1:129]...)
			}
			expected = []hexutil.Bytes{batch, topups}
		}
		if !reflect.DeepEqual(requests[index], expected) {
			t.Fatalf("extension block %d: signed calls did not produce the exact admitted batches", index)
		}
	})
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatal(err)
	}

	before := mustRegistryState(t, chain, parent).GetBalance(credentialDepositAddress).ToBig()
	for index, block := range blocks {
		admitted := int64(admittedCalls[index])
		state := mustRegistryState(t, chain, block)
		after := state.GetBalance(credentialDepositAddress).ToBig()
		expectedBalance := new(big.Int).Add(before, new(big.Int).Mul(template.Value(), big.NewInt(admitted)))
		if len(depositCalls[index]) != 0 {
			expectedBalance.Add(expectedBalance, new(big.Int).Mul(depositValue, big.NewInt(admitted)))
			for i, call := range depositCalls[index] {
				key := crypto.Keccak256Hash(occupancyDomain, call[1:41])
				slot := crypto.Keccak256Hash(key[:], make([]byte, 32))
				var want common.Hash
				if i < int(admitted) {
					want[31] = 1
				}
				if state.GetState(registryAddress, slot) != want {
					t.Fatalf("extension block %d: unexpected occupancy at %d", index, i)
				}
			}
		}
		if after.Cmp(expectedBalance) != 0 {
			t.Fatalf("extension block %d: balance does not reflect admitted funding", index)
		}
		before = after
		for _, counter := range []byte{1, 2} {
			if state.GetState(credentialDepositAddress, common.Hash{31: counter}) != (common.Hash{}) {
				t.Fatalf("extension block %d: counter %d did not reset", index, counter)
			}
		}
		receipts := chain.GetReceiptsByHash(block.Hash())
		if len(receipts) != attemptedCalls[index]+len(depositCalls[index]) {
			t.Fatal("missing cap-check receipts")
		}
		for i, receipt := range receipts {
			isOverflow := index == 0 && (i == len(receipts)-1 || len(deposits) != 0 && i == cap)
			if (receipt.Status == types.ReceiptStatusFailed) != isOverflow {
				t.Fatalf("extension block %d: unexpected receipt status at %d", index, i)
			}
		}
		if output != "" {
			writeCapWitness(t, output, [2]string{"cap-full", "cap-reset"}[index], chain, block, requests[index])
		}
		t.Logf("extension %d block %s state %s receipts %s requests %s BAL %s",
			block.NumberU64(), block.Hash(), block.Root(), block.ReceiptHash(),
			block.RequestsHash(), block.BlockAccessListHash())
	}
	t.Logf("admitted %d/%d signed top-ups, rejected overflow, admitted the next block's top-up", cap, cap+1)
	if len(deposits) != 0 {
		t.Logf("admitted %d/%d signed deposits alongside top-ups and admitted the overflow deposit after reset", cap, cap+1)
	}
}

func writeCapWitness(t *testing.T, output, name string, chain *BlockChain, block *types.Block, requests []hexutil.Bytes) {
	t.Helper()
	encode := func(value any) []byte {
		data, err := rlp.EncodeToBytes(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	raw := encode(block)
	witness, err := json.Marshal(prefixWitness{
		AccessList: encode(block.AccessList()), Genesis: encode(chain.Genesis()),
		Block: raw, Parent: block.Hash(), StateRoot: block.Root(), ReceiptsRoot: block.ReceiptHash(),
		RequestsHash: block.RequestsHash(), BALHash: block.Header().BlockAccessListHash,
		Receipts: encode(chain.GetReceiptsByHash(block.Hash())), Requests: requests,
	})
	if err != nil {
		t.Fatal(err)
	}
	for ext, data := range map[string][]byte{".json": witness, ".rlp": raw} {
		if err := os.WriteFile(filepath.Join(output, name+ext), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func checkDepositLifecycle(t *testing.T, chain *BlockChain, parent, cutoff, funding *types.Block, calls []fundingCall, requests []hexutil.Bytes) []common.Hash {
	t.Helper()
	// premature finalize, direct, preregister, mismatched finalize, finalize,
	// duplicate direct, invalid proof, and a preregistration left pending.
	success := []bool{false, true, true, false, true, false, false, true}
	receipts := chain.GetReceiptsByHash(funding.Hash())
	if len(calls) != len(success) || len(receipts) < len(calls) {
		t.Fatal("wrong deposit scenario length")
	}
	for index, receipt := range receipts[len(receipts)-len(calls):] {
		if (receipt.Status == types.ReceiptStatusSuccessful) != success[index] {
			t.Fatalf("deposit call %d: unexpected receipt status %d (gas %d)", index, receipt.Status, receipt.GasUsed)
		}
	}
	if len(requests) != 2 || len(requests[0]) != 257 || requests[0][0] != 9 {
		t.Fatal("expected exactly two deposit request records plus the top-up batch")
	}
	for index, call := range []fundingCall{calls[1], calls[4]} {
		if !bytes.Equal(requests[0][1+128*index:1+128*(index+1)], call.Data[1:129]) {
			t.Fatalf("deposit request %d does not match the admitted calldata", index)
		}
	}
	start := mustRegistryState(t, chain, cutoff)
	end := mustRegistryState(t, chain, funding)
	balanceDelta := new(big.Int).Sub(end.GetBalance(credentialDepositAddress).ToBig(), start.GetBalance(credentialDepositAddress).ToBig())
	if balanceDelta.Cmp(new(big.Int).Add(big.NewInt(2_000_000_000), new(big.Int).Mul(big.NewInt(65), big.NewInt(1_000_000_000_000_000_000)))) != 0 {
		t.Fatal("deposit balance differs from admitted payments")
	}
	var slots []common.Hash
	zero, occupied := common.Hash{}, common.Hash{31: 1}
	for i, call := range []fundingCall{calls[1], calls[4], calls[7]} {
		settings := call.Data[1:121]
		key := crypto.Keccak256Hash(occupancyDomain, settings[:40])
		slot := crypto.Keccak256Hash(key[:], zero[:])
		want := occupied
		if i == 2 {
			domain := crypto.Keccak256([]byte("PQ validator deposit v1"))
			want = crypto.Keccak256Hash(domain, chain.Config().ChainID.FillBytes(make([]byte, 32)), credentialDepositAddress[:], settings)
		}
		if mustRegistryState(t, chain, parent).GetState(registryAddress, slot) != zero ||
			start.GetState(registryAddress, slot) != zero || end.GetState(registryAddress, slot) != want {
			t.Fatalf("deposit registry transition differs at case %d", i)
		}
		slots = append(slots, slot)
	}
	t.Log("verified direct deposit, preregistration, finalization, failures, pending registry and payments")
	return slots
}

func checkCompetingFundingBlock(t *testing.T, chain *BlockChain, funding *types.Block, requests []hexutil.Bytes, raw []byte) {
	t.Helper()
	var competing types.Block
	if err := rlp.DecodeBytes(raw, &competing); err != nil {
		t.Fatal(err)
	}
	if competing.Hash() == funding.Hash() || competing.ParentHash() != funding.ParentHash() ||
		competing.NumberU64() != funding.NumberU64() {
		t.Fatal("expected a distinct funding block on the same cutoff parent")
	}
	if len(requests) == 0 || len(requests[0]) != 257 || requests[0][0] != 9 {
		t.Fatal("expected two admitted deposits in the funding branch")
	}
	parent := chain.GetBlock(funding.ParentHash(), funding.NumberU64()-1)
	if parent == nil {
		t.Fatal("missing imported cutoff parent")
	}
	zero, occupied := common.Hash{}, common.Hash{31: 1}
	for _, block := range []*types.Block{&competing, funding} {
		if err := chain.SetHead(parent.NumberU64()); err != nil {
			t.Fatal(err)
		}
		if chain.CurrentBlock().Hash() != parent.Hash() {
			t.Fatal("failed to restore the cutoff parent")
		}
		if _, err := chain.InsertChain([]*types.Block{block}); err != nil {
			t.Fatal(err)
		}
		if chain.CurrentBlock().Hash() != block.Hash() {
			t.Fatal("competing funding block did not become the head")
		}
		state := mustRegistryState(t, chain, block)
		want := zero
		if block == funding {
			want = occupied
		}
		for i := 0; i < 2; i++ {
			key := crypto.Keccak256Hash(occupancyDomain, requests[0][1+i*128:41+i*128])
			slot := crypto.Keccak256Hash(key[:], zero[:])
			if state.GetState(registryAddress, slot) != want {
				t.Fatalf("branch %s has unexpected deposit occupancy", block.Hash())
			}
		}
	}
	t.Logf("imported competing funding blocks %s and %s from cutoff %s",
		competing.Hash(), funding.Hash(), parent.Hash())
}
