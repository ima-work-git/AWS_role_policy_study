/* ===== IAMクエスト: スキル定義 ===== */
// 各スキルは XP を稼ぐとレベルが上がる。
// レベルは sqrt(xp / 40) + 1 の整数部分で算出 (30XPで2, 160XPで3, 360XPで4, …)。

window.SKILLS = [
  {
    id: 'syntax',
    name: 'ポリシー構文',
    desc: 'Version / Statement / Effect / Action / Resource の書式を理解する',
  },
  {
    id: 'action',
    name: 'アクション掌握',
    desc: 'AWSサービスごとの API アクション名を覚える',
  },
  {
    id: 'resource',
    name: 'リソース指定（ARN）',
    desc: 'バケット・オブジェクト・テーブル等の ARN を正しく書ける',
  },
  {
    id: 'least',
    name: '最小権限の心得',
    desc: '要件ぴったりの権限を与え、不要な強権を避ける',
  },
  {
    id: 'condition',
    name: '条件魔法',
    desc: 'Condition 要素と各種演算子を使いこなす',
  },
  {
    id: 'trust',
    name: '信頼関係',
    desc: 'Role の Trust Policy（誰が引き受けられるか）を設計する',
  },
  {
    id: 'deny',
    name: '暗黒のDeny',
    desc: 'Deny が Allow を上書きするポリシー評価を理解する',
  },
  {
    id: 'abac',
    name: 'ABAC術',
    desc: 'タグベースの属性アクセス制御を設計する',
  },
  {
    id: 'boundary',
    name: '権限境界',
    desc: 'Permissions Boundary で「最大許可」を制御する',
  },
  {
    id: 'cross',
    name: 'クロスアカウント',
    desc: '別アカウントへのアクセス許可と ExternalId を扱う',
  },
];

window.computeSkillLevel = function(xp) {
  // Lv1開始、100XPで2, 400XPで3, 900XPで4, ...（軽め）
  const lv = Math.floor(Math.sqrt(Math.max(0, xp) / 40)) + 1;
  return lv;
};

window.xpForNextLevel = function(xp) {
  const lv = window.computeSkillLevel(xp);
  const next = lv * lv * 40;
  return { current: xp, next, ratio: Math.min(1, xp / next) };
};
