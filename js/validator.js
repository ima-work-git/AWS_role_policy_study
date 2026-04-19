/* ===== IAMクエスト: ポリシー判定ヘルパー =====
 * どのクエストでも共通で使う構造検証ユーティリティ。
 * 各 quest.validate(policy) は、これらを組み合わせて {ok, issues, warnings, good} を返す。
 *
 * すべて IAM JSON policy language (Version 2012-10-17) の仕様に準拠。
 * 参考: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements.html
 */

window.IAM = (function () {

  /** 文字列 or 配列 を常に配列で返す（IAM仕様ではどちらもOKだが、判定は配列で） */
  function arr(v) {
    if (v === undefined || v === null) return [];
    return Array.isArray(v) ? v.slice() : [v];
  }

  /** JSON パース。失敗時は {error} を含む結果を返す。 */
  function parsePolicy(text) {
    if (typeof text !== 'string') return { error: '文字列ではない。' };
    const trimmed = text.trim();
    if (!trimmed) return { error: '空だよ。ポリシーを書こう。' };
    try {
      const obj = JSON.parse(trimmed);
      if (typeof obj !== 'object' || obj === null) {
        return { error: 'JSONオブジェクトじゃない（{ } で始まるべき）。' };
      }
      return { policy: obj };
    } catch (e) {
      return { error: 'JSONとしてパースできない: ' + e.message };
    }
  }

  /** ポリシーの基本構造チェック（Version / Statement） */
  function baseChecks(policy) {
    const issues = [];
    const warnings = [];
    const good = [];
    if (!policy.Version) {
      warnings.push('Version フィールドが無い。現行仕様では "2012-10-17" を必ず指定することが AWS 公式で推奨されている。');
    } else if (policy.Version === '2012-10-17') {
      good.push('Version "2012-10-17" (現行) を指定している。');
    } else if (policy.Version === '2008-10-17') {
      warnings.push('Version が "2008-10-17" は旧仕様。ポリシー変数などが使えない。"2012-10-17" を使うべき。');
    } else {
      issues.push('Version は "2012-10-17" でなければならない。受け取った値: ' + JSON.stringify(policy.Version));
    }

    if (!policy.Statement) {
      issues.push('Statement フィールドが無い。');
      return { issues, warnings, good, statements: [] };
    }
    const stmts = arr(policy.Statement);
    if (stmts.length === 0) {
      issues.push('Statement が空。');
    }
    stmts.forEach((s, i) => {
      if (!s || typeof s !== 'object') {
        issues.push(`Statement[${i}] がオブジェクトじゃない。`);
        return;
      }
      if (!s.Effect) issues.push(`Statement[${i}] に Effect が無い。`);
      else if (s.Effect !== 'Allow' && s.Effect !== 'Deny') {
        issues.push(`Statement[${i}].Effect は "Allow" か "Deny" のみ。受け取った: ${JSON.stringify(s.Effect)}`);
      }
    });

    return { issues, warnings, good, statements: stmts };
  }

  /** 単一 Statement が、指定された条件をすべて満たすかチェック */
  function matchStatement(stmt, spec) {
    // spec: {effect, actions(all), anyOfActions, forbidActions, resources(all), anyOfResources, forbidResources, principalService, conditions}
    const reasons = [];
    if (spec.effect && stmt.Effect !== spec.effect) {
      reasons.push(`Effect が ${spec.effect} ではない (${stmt.Effect})`);
    }
    const acts = arr(stmt.Action);
    const notActs = arr(stmt.NotAction);
    if (spec.actions) {
      for (const a of spec.actions) {
        if (!actionMatches(acts, a)) reasons.push(`Action に ${a} が含まれていない`);
      }
    }
    if (spec.forbidActions) {
      for (const a of spec.forbidActions) {
        if (actionMatches(acts, a)) reasons.push(`Action に ${a} を含めてはいけない（過剰な権限）`);
      }
    }
    if (spec.noWildcardAction && acts.some(a => a === '*' || /:\*/.test(a) && !spec.allowServiceWildcard)) {
      // 明示的に「ワイルドカード不可」と指定した場合
    }

    const res = arr(stmt.Resource);
    if (spec.resources) {
      for (const r of spec.resources) {
        if (!res.some(x => x === r)) reasons.push(`Resource に ${r} が含まれていない`);
      }
    }
    if (spec.forbidResources) {
      for (const r of spec.forbidResources) {
        if (res.some(x => x === r)) reasons.push(`Resource に ${r} を含めてはいけない`);
      }
    }
    if (spec.resourceEquals) {
      if (!setEquals(res, spec.resourceEquals)) {
        reasons.push(`Resource の集合が期待と一致しない。期待: ${JSON.stringify(spec.resourceEquals)} / 実際: ${JSON.stringify(res)}`);
      }
    }
    if (spec.principalService) {
      const p = stmt.Principal;
      const svc = p && p.Service ? arr(p.Service) : [];
      for (const s of arr(spec.principalService)) {
        if (!svc.includes(s)) reasons.push(`Principal.Service に ${s} が含まれていない`);
      }
    }
    if (spec.principalAWS) {
      const p = stmt.Principal;
      const aws = p && p.AWS ? arr(p.AWS) : [];
      for (const a of arr(spec.principalAWS)) {
        if (!aws.includes(a)) reasons.push(`Principal.AWS に ${a} が含まれていない`);
      }
    }
    if (spec.noPrincipalWildcard) {
      const p = stmt.Principal;
      const flat = p && typeof p === 'object' ? JSON.stringify(p) : String(p);
      if (flat === '"*"' || /"\*"/.test(flat)) {
        reasons.push('Principal に "*" が使われている（誰でも引き受け可能＝危険）');
      }
    }
    if (spec.conditions) {
      const c = stmt.Condition || {};
      for (const cond of spec.conditions) {
        const op = c[cond.op];
        if (!op) {
          reasons.push(`Condition に ${cond.op} 演算子が無い`);
          continue;
        }
        const val = op[cond.key];
        if (val === undefined) {
          reasons.push(`Condition.${cond.op} に キー ${cond.key} が無い`);
          continue;
        }
        const vals = arr(val).map(String);
        for (const expected of arr(cond.value)) {
          if (!vals.includes(String(expected))) {
            reasons.push(`Condition.${cond.op}.${cond.key} に ${expected} が含まれていない`);
          }
        }
      }
    }
    return reasons;
  }

  function actionMatches(list, needle) {
    if (list.includes('*')) return true;
    if (list.includes(needle)) return true;
    // service wildcard "s3:*" matches "s3:GetObject"
    for (const a of list) {
      if (typeof a !== 'string') continue;
      const m = a.match(/^([a-zA-Z0-9-]+):\*$/);
      if (m && needle.startsWith(m[1] + ':')) return true;
    }
    return false;
  }

  function setEquals(a, b) {
    if (a.length !== b.length) return false;
    const sa = new Set(a.map(String));
    for (const x of b) if (!sa.has(String(x))) return false;
    return true;
  }

  /** いずれかの Statement が spec にマッチしたか */
  function hasStatementMatching(stmts, spec) {
    for (const s of stmts) {
      const reasons = matchStatement(s, spec);
      if (reasons.length === 0) return { found: true, statement: s };
    }
    return { found: false };
  }

  /** 過剰な権限を検出（ワイルドカードの検査） */
  function overlyBroad(stmts) {
    const findings = [];
    stmts.forEach((s, i) => {
      if (s.Effect !== 'Allow') return;
      const acts = arr(s.Action);
      const res = arr(s.Resource);
      if (acts.includes('*')) findings.push(`Statement[${i}] は Action に "*" を含む（ほぼ全権限）`);
      if (res.includes('*')) findings.push(`Statement[${i}] は Resource が "*"（全リソース）`);
    });
    return findings;
  }

  return {
    arr, parsePolicy, baseChecks, matchStatement,
    hasStatementMatching, overlyBroad, actionMatches, setEquals,
  };
})();
