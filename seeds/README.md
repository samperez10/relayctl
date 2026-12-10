# Put inventory.json here before uploading.

`install.sh` reads `seeds/inventory.json` by default. Build it from the raw lists
on the machine that has them:

```sh
python3 scripts/merge_seeds.py --ss ss_embedded.json --panel panel.json \
  --out seeds/inventory.json
```

The file carries live credentials (Shadowsocks passwords, Reality UUIDs and
public keys), so `seeds/*.json` is gitignored. It travels inside the upload
archive, nothing else.
