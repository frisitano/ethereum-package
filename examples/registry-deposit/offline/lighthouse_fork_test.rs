use std::io::Write;

use types::{Config, Epoch, EthSpec, ForkName, MainnetEthSpec};

#[test]
fn checkpoint_drops_the_izar_schedule() {
    let baseline = MainnetEthSpec::default_spec();
    let heze = ForkName::Heze.make_genesis_spec(baseline.clone());
    let config = Config::from_chain_spec::<MainnetEthSpec>(&heze);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    yaml_serde::to_writer(&mut file, &config).unwrap();
    writeln!(file, "IZAR_FORK_EPOCH: 1\nIZAR_FORK_VERSION: 0x09000000").unwrap();
    file.flush().unwrap();

    let decoded = Config::from_file(file.path()).unwrap();
    assert_eq!(config, decoded, "the candidate Izar fields had no effect");
    let spec = decoded
        .apply_to_chain_spec::<MainnetEthSpec>(&baseline)
        .unwrap();
    assert_eq!(spec.fork_name_at_epoch(Epoch::new(0)), ForkName::Heze);
    assert_eq!(spec.fork_name_at_epoch(Epoch::new(1)), ForkName::Heze);
    let err = "izar".parse::<ForkName>().unwrap_err();
    assert_eq!(err, "unknown fork name: izar");
    eprintln!("Configured Izar at epoch 1; decoded fork is Heze; {err}");
}
