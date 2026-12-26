// Sentence-level error detection, no source corrections or reviewer labels in the prompt.
import {readFile, writeFile} from "node:fs/promises";
import {createHash} from "node:crypto";
import {loadModel} from "../.cache/bekko-source/browser/src/node.js";
import {renderDecision} from "../.cache/bekko-source/browser/src/decision.js";

const dir = ".cache/bekko";
for (const [file, hash] of Object.entries({
  "manifest.json": "f8f3b0c8a7287ca58cf18a27376c68ef45adc834270e06cdc7f3d5952e5c5476",
  "model.onnx": "1a27d9ce0f44ddb8e3247aec245e3c05e2425996d5ff0def114a093c58c464de",
  "tokenizer.json": "dd8374bb8bd74c2112989a24697e0ba494c6258ed758c0701a62957e67d38cea",
  "tokenizer_config.json": "6459575245dbb8f85afefb89547b4a0c88b45934810483c806f885b1a5ad801d"
})) {
  if (createHash("sha256").update(await readFile(dir+"/"+file)).digest("hex") !== hash)
    throw Error("Unexpected hash for "+file);
}
const model = await loadModel(dir);
try {
  const results = [];
  for (const data of ["writer", "technical", "cache/cweb", "cache/conll14", "cache/jfleg"]) {
    const input = await readFile("bench/data/"+data+".jsonl","utf8");
    for (const line of input.trimEnd().split("\n")) {
      const {id, text} = JSON.parse(line);
      const start = performance.now();
      const out = await model.predict(renderDecision({
        task: "noul",
        instruction: "Does the English sentence contain a clear grammar, spelling or punctuation error?",
        state: {sentence: text},
        criteria: [
          {id:"true", description:"The sentence needs a correction."},
          {id:"false", description:"The sentence can be left unchanged. Ignore stylistic preferences."}
        ]
      }));
      if (!Number.isFinite(out.probability_yes)) throw Error("Invalid score");
      results.push(JSON.stringify({id, p:out.probability_yes, ms:performance.now()-start}));
    }
    console.log(data,results.length);
  }
  await writeFile(".cache/bekko.jsonl",results.join("\n")+"\n");
} finally {
  await model.release();
}
