use std::{env, fs, hint::black_box, time::Instant};

fn verify() {
    let bytes = fs::read("expected").unwrap();
    let mut words = bytes.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]]));
    let [states, elements, lists, attrs] = std::array::from_fn(|_| words.next().unwrap());
    for state in 0..states {
        for symbol in 0..elements {
            let got = model::step(state.into(), symbol).unwrap_or(65535);
            assert_eq!(got, u32::from(words.next().unwrap()), "state {state}, symbol {symbol}");
        }
    }
    for list in 0..lists {
        for attr in 0..attrs {
            let got = model::attribute(list.into(), attr).unwrap_or(65535);
            assert_eq!(got, words.next().unwrap(), "list {list}, attribute {attr}");
        }
        assert_eq!(model::attribute(list.into(), g::NONE), None);
    }
    for state in 0..states {
        let flag = bytes[bytes.len() - states as usize + state as usize];
        assert_eq!(model::accepting(state.into()), flag != 0, "state {state}");
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let rounds: usize = args.next().unwrap().parse().unwrap();
    let docs: Vec<_> = args.map(|path| fs::read(path).unwrap()).collect();
    if rounds == 0 {
        verify();
        for doc in &docs {
            println!("{:?}", validate(doc, true));
        }
        return;
    }
    let pass = || docs.iter().map(|doc| validate(black_box(doc), false).0).sum::<usize>();
    let errors = pass();
    let start = Instant::now();
    for _ in 0..rounds {
        assert_eq!(black_box(pass()), errors);
    }
    println!("{}", start.elapsed().as_secs_f64() / rounds as f64);
}
