import json
import random
from pathlib import Path

import pytest

from litmus.cli import main
from litmus.model import Model, read_dataset, train


def _dataset(path: Path, n: int = 120) -> Path:
    """Synthetic, clearly separable data: enough to prove the pipeline works end to end."""
    rng = random.Random(1)
    good = [
        "https://www.example.com/docs/page{}",
        "https://blog.example.org/post/{}",
        "https://shop.example.net/item/{}",
        "https://news.example.com/story/{}",
    ]
    bad = [
        "http://paypal-verify-{}.example.tk/login",
        "http://203.0.113.{}/payload.exe",
        "http://secure-account-{}.example.xyz/verify/signin",
        "http://bit.ly/x{}",
    ]
    rows = ["url,label"]
    for i in range(n):
        rows.append(f"{rng.choice(good).format(i)},0")
        rows.append(f"{rng.choice(bad).format(i % 250)},1")
    path.write_text("\n".join(rows))
    return path


def test_read_dataset_accepts_label_spellings(tmp_path):
    p = tmp_path / "d.csv"
    p.write_text("URL,Lable\nhttp://a.example,malicious\nhttp://b.example,benign\nx,?\n")
    assert read_dataset(p) == (["http://a.example", "http://b.example"], [1, 0])


def test_train_save_load_roundtrip(tmp_path):
    urls, labels = read_dataset(_dataset(tmp_path / "d.csv"))
    model, metrics = train(urls, labels)
    assert metrics["f1"] > 0.9
    model.save(tmp_path / "m.npz")
    loaded = Model.load(tmp_path / "m.npz")
    assert loaded.probability("http://paypal-verify-9.example.tk/login") > 0.5
    assert loaded.probability("https://www.example.com/docs/page9") < 0.5


def test_model_file_refuses_pickles(tmp_path):
    bad = tmp_path / "bad.npz"
    bad.write_bytes(b"not a model")
    with pytest.raises(ValueError):
        Model.load(bad)


def test_cli_check_json_and_fail_on(capsys):
    assert main(["check", "https://paypa1.com/", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["signals"][0]["id"] == "typosquat"
    assert main(["check", "https://paypa1.com/", "--fail-on", "suspicious"]) == 1
    assert main(["check", "https://github.com/", "--fail-on", "suspicious"]) == 0


def test_cli_reads_file_and_trains(tmp_path, capsys):
    urls = tmp_path / "urls.txt"
    urls.write_text("# comment\nhxxp://evil[.]tk/login\nhttps://github.com/\n")
    assert main(["check", "-f", str(urls)]) == 0
    assert "hxxp://evil[.]tk/login" in capsys.readouterr().out
    out = tmp_path / "m.npz"
    assert main(["train", str(_dataset(tmp_path / "d.csv")), "-o", str(out)]) == 0
    assert out.exists()
    assert main(["check", "https://github.com/", "-m", str(out)]) == 0


def test_cli_no_urls(capsys):
    assert main(["check"]) == 2
