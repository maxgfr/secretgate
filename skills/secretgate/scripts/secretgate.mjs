#!/usr/bin/env node
var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __esm = (fn, res, err) => function __init() {
  if (err) throw err[0];
  try {
    return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
  } catch (e) {
    throw err = [e], e;
  }
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/scanner.js
function createScanner(text, ignoreTrivia = false) {
  const len = text.length;
  let pos = 0, value = "", tokenOffset = 0, token = 16, lineNumber = 0, lineStartOffset = 0, tokenLineStartOffset = 0, prevTokenLineStartOffset = 0, scanError = 0;
  function scanHexDigits(count, exact) {
    let digits = 0;
    let value2 = 0;
    while (digits < count || !exact) {
      let ch = text.charCodeAt(pos);
      if (ch >= 48 && ch <= 57) {
        value2 = value2 * 16 + ch - 48;
      } else if (ch >= 65 && ch <= 70) {
        value2 = value2 * 16 + ch - 65 + 10;
      } else if (ch >= 97 && ch <= 102) {
        value2 = value2 * 16 + ch - 97 + 10;
      } else {
        break;
      }
      pos++;
      digits++;
    }
    if (digits < count) {
      value2 = -1;
    }
    return value2;
  }
  function setPosition(newPosition) {
    pos = newPosition;
    value = "";
    tokenOffset = 0;
    token = 16;
    scanError = 0;
  }
  function scanNumber() {
    let start = pos;
    if (text.charCodeAt(pos) === 48) {
      pos++;
    } else {
      pos++;
      while (pos < text.length && isDigit(text.charCodeAt(pos))) {
        pos++;
      }
    }
    if (pos < text.length && text.charCodeAt(pos) === 46) {
      pos++;
      if (pos < text.length && isDigit(text.charCodeAt(pos))) {
        pos++;
        while (pos < text.length && isDigit(text.charCodeAt(pos))) {
          pos++;
        }
      } else {
        scanError = 3;
        return text.substring(start, pos);
      }
    }
    let end = pos;
    if (pos < text.length && (text.charCodeAt(pos) === 69 || text.charCodeAt(pos) === 101)) {
      pos++;
      if (pos < text.length && text.charCodeAt(pos) === 43 || text.charCodeAt(pos) === 45) {
        pos++;
      }
      if (pos < text.length && isDigit(text.charCodeAt(pos))) {
        pos++;
        while (pos < text.length && isDigit(text.charCodeAt(pos))) {
          pos++;
        }
        end = pos;
      } else {
        scanError = 3;
      }
    }
    return text.substring(start, end);
  }
  function scanString() {
    let result = "", start = pos;
    while (true) {
      if (pos >= len) {
        result += text.substring(start, pos);
        scanError = 2;
        break;
      }
      const ch = text.charCodeAt(pos);
      if (ch === 34) {
        result += text.substring(start, pos);
        pos++;
        break;
      }
      if (ch === 92) {
        result += text.substring(start, pos);
        pos++;
        if (pos >= len) {
          scanError = 2;
          break;
        }
        const ch2 = text.charCodeAt(pos++);
        switch (ch2) {
          case 34:
            result += '"';
            break;
          case 92:
            result += "\\";
            break;
          case 47:
            result += "/";
            break;
          case 98:
            result += "\b";
            break;
          case 102:
            result += "\f";
            break;
          case 110:
            result += "\n";
            break;
          case 114:
            result += "\r";
            break;
          case 116:
            result += "	";
            break;
          case 117:
            const ch3 = scanHexDigits(4, true);
            if (ch3 >= 0) {
              result += String.fromCharCode(ch3);
            } else {
              scanError = 4;
            }
            break;
          default:
            scanError = 5;
        }
        start = pos;
        continue;
      }
      if (ch >= 0 && ch <= 31) {
        if (isLineBreak(ch)) {
          result += text.substring(start, pos);
          scanError = 2;
          break;
        } else {
          scanError = 6;
        }
      }
      pos++;
    }
    return result;
  }
  function scanNext() {
    value = "";
    scanError = 0;
    tokenOffset = pos;
    lineStartOffset = lineNumber;
    prevTokenLineStartOffset = tokenLineStartOffset;
    if (pos >= len) {
      tokenOffset = len;
      return token = 17;
    }
    let code = text.charCodeAt(pos);
    if (isWhiteSpace(code)) {
      do {
        pos++;
        value += String.fromCharCode(code);
        code = text.charCodeAt(pos);
      } while (isWhiteSpace(code));
      return token = 15;
    }
    if (isLineBreak(code)) {
      pos++;
      value += String.fromCharCode(code);
      if (code === 13 && text.charCodeAt(pos) === 10) {
        pos++;
        value += "\n";
      }
      lineNumber++;
      tokenLineStartOffset = pos;
      return token = 14;
    }
    switch (code) {
      // tokens: []{}:,
      case 123:
        pos++;
        return token = 1;
      case 125:
        pos++;
        return token = 2;
      case 91:
        pos++;
        return token = 3;
      case 93:
        pos++;
        return token = 4;
      case 58:
        pos++;
        return token = 6;
      case 44:
        pos++;
        return token = 5;
      // strings
      case 34:
        pos++;
        value = scanString();
        return token = 10;
      // comments
      case 47:
        const start = pos - 1;
        if (text.charCodeAt(pos + 1) === 47) {
          pos += 2;
          while (pos < len) {
            if (isLineBreak(text.charCodeAt(pos))) {
              break;
            }
            pos++;
          }
          value = text.substring(start, pos);
          return token = 12;
        }
        if (text.charCodeAt(pos + 1) === 42) {
          pos += 2;
          const safeLength = len - 1;
          let commentClosed = false;
          while (pos < safeLength) {
            const ch = text.charCodeAt(pos);
            if (ch === 42 && text.charCodeAt(pos + 1) === 47) {
              pos += 2;
              commentClosed = true;
              break;
            }
            pos++;
            if (isLineBreak(ch)) {
              if (ch === 13 && text.charCodeAt(pos) === 10) {
                pos++;
              }
              lineNumber++;
              tokenLineStartOffset = pos;
            }
          }
          if (!commentClosed) {
            pos++;
            scanError = 1;
          }
          value = text.substring(start, pos);
          return token = 13;
        }
        value += String.fromCharCode(code);
        pos++;
        return token = 16;
      // numbers
      case 45:
        value += String.fromCharCode(code);
        pos++;
        if (pos === len || !isDigit(text.charCodeAt(pos))) {
          return token = 16;
        }
      // found a minus, followed by a number so
      // we fall through to proceed with scanning
      // numbers
      case 48:
      case 49:
      case 50:
      case 51:
      case 52:
      case 53:
      case 54:
      case 55:
      case 56:
      case 57:
        value += scanNumber();
        return token = 11;
      // literals and unknown symbols
      default:
        while (pos < len && isUnknownContentCharacter(code)) {
          pos++;
          code = text.charCodeAt(pos);
        }
        if (tokenOffset !== pos) {
          value = text.substring(tokenOffset, pos);
          switch (value) {
            case "true":
              return token = 8;
            case "false":
              return token = 9;
            case "null":
              return token = 7;
          }
          return token = 16;
        }
        value += String.fromCharCode(code);
        pos++;
        return token = 16;
    }
  }
  function isUnknownContentCharacter(code) {
    if (isWhiteSpace(code) || isLineBreak(code)) {
      return false;
    }
    switch (code) {
      case 125:
      case 93:
      case 123:
      case 91:
      case 34:
      case 58:
      case 44:
      case 47:
        return false;
    }
    return true;
  }
  function scanNextNonTrivia() {
    let result;
    do {
      result = scanNext();
    } while (result >= 12 && result <= 15);
    return result;
  }
  return {
    setPosition,
    getPosition: () => pos,
    scan: ignoreTrivia ? scanNextNonTrivia : scanNext,
    getToken: () => token,
    getTokenValue: () => value,
    getTokenOffset: () => tokenOffset,
    getTokenLength: () => pos - tokenOffset,
    getTokenStartLine: () => lineStartOffset,
    getTokenStartCharacter: () => tokenOffset - prevTokenLineStartOffset,
    getTokenError: () => scanError
  };
}
function isWhiteSpace(ch) {
  return ch === 32 || ch === 9;
}
function isLineBreak(ch) {
  return ch === 10 || ch === 13;
}
function isDigit(ch) {
  return ch >= 48 && ch <= 57;
}
var CharacterCodes;
var init_scanner = __esm({
  "node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/scanner.js"() {
    "use strict";
    (function(CharacterCodes2) {
      CharacterCodes2[CharacterCodes2["lineFeed"] = 10] = "lineFeed";
      CharacterCodes2[CharacterCodes2["carriageReturn"] = 13] = "carriageReturn";
      CharacterCodes2[CharacterCodes2["space"] = 32] = "space";
      CharacterCodes2[CharacterCodes2["_0"] = 48] = "_0";
      CharacterCodes2[CharacterCodes2["_1"] = 49] = "_1";
      CharacterCodes2[CharacterCodes2["_2"] = 50] = "_2";
      CharacterCodes2[CharacterCodes2["_3"] = 51] = "_3";
      CharacterCodes2[CharacterCodes2["_4"] = 52] = "_4";
      CharacterCodes2[CharacterCodes2["_5"] = 53] = "_5";
      CharacterCodes2[CharacterCodes2["_6"] = 54] = "_6";
      CharacterCodes2[CharacterCodes2["_7"] = 55] = "_7";
      CharacterCodes2[CharacterCodes2["_8"] = 56] = "_8";
      CharacterCodes2[CharacterCodes2["_9"] = 57] = "_9";
      CharacterCodes2[CharacterCodes2["a"] = 97] = "a";
      CharacterCodes2[CharacterCodes2["b"] = 98] = "b";
      CharacterCodes2[CharacterCodes2["c"] = 99] = "c";
      CharacterCodes2[CharacterCodes2["d"] = 100] = "d";
      CharacterCodes2[CharacterCodes2["e"] = 101] = "e";
      CharacterCodes2[CharacterCodes2["f"] = 102] = "f";
      CharacterCodes2[CharacterCodes2["g"] = 103] = "g";
      CharacterCodes2[CharacterCodes2["h"] = 104] = "h";
      CharacterCodes2[CharacterCodes2["i"] = 105] = "i";
      CharacterCodes2[CharacterCodes2["j"] = 106] = "j";
      CharacterCodes2[CharacterCodes2["k"] = 107] = "k";
      CharacterCodes2[CharacterCodes2["l"] = 108] = "l";
      CharacterCodes2[CharacterCodes2["m"] = 109] = "m";
      CharacterCodes2[CharacterCodes2["n"] = 110] = "n";
      CharacterCodes2[CharacterCodes2["o"] = 111] = "o";
      CharacterCodes2[CharacterCodes2["p"] = 112] = "p";
      CharacterCodes2[CharacterCodes2["q"] = 113] = "q";
      CharacterCodes2[CharacterCodes2["r"] = 114] = "r";
      CharacterCodes2[CharacterCodes2["s"] = 115] = "s";
      CharacterCodes2[CharacterCodes2["t"] = 116] = "t";
      CharacterCodes2[CharacterCodes2["u"] = 117] = "u";
      CharacterCodes2[CharacterCodes2["v"] = 118] = "v";
      CharacterCodes2[CharacterCodes2["w"] = 119] = "w";
      CharacterCodes2[CharacterCodes2["x"] = 120] = "x";
      CharacterCodes2[CharacterCodes2["y"] = 121] = "y";
      CharacterCodes2[CharacterCodes2["z"] = 122] = "z";
      CharacterCodes2[CharacterCodes2["A"] = 65] = "A";
      CharacterCodes2[CharacterCodes2["B"] = 66] = "B";
      CharacterCodes2[CharacterCodes2["C"] = 67] = "C";
      CharacterCodes2[CharacterCodes2["D"] = 68] = "D";
      CharacterCodes2[CharacterCodes2["E"] = 69] = "E";
      CharacterCodes2[CharacterCodes2["F"] = 70] = "F";
      CharacterCodes2[CharacterCodes2["G"] = 71] = "G";
      CharacterCodes2[CharacterCodes2["H"] = 72] = "H";
      CharacterCodes2[CharacterCodes2["I"] = 73] = "I";
      CharacterCodes2[CharacterCodes2["J"] = 74] = "J";
      CharacterCodes2[CharacterCodes2["K"] = 75] = "K";
      CharacterCodes2[CharacterCodes2["L"] = 76] = "L";
      CharacterCodes2[CharacterCodes2["M"] = 77] = "M";
      CharacterCodes2[CharacterCodes2["N"] = 78] = "N";
      CharacterCodes2[CharacterCodes2["O"] = 79] = "O";
      CharacterCodes2[CharacterCodes2["P"] = 80] = "P";
      CharacterCodes2[CharacterCodes2["Q"] = 81] = "Q";
      CharacterCodes2[CharacterCodes2["R"] = 82] = "R";
      CharacterCodes2[CharacterCodes2["S"] = 83] = "S";
      CharacterCodes2[CharacterCodes2["T"] = 84] = "T";
      CharacterCodes2[CharacterCodes2["U"] = 85] = "U";
      CharacterCodes2[CharacterCodes2["V"] = 86] = "V";
      CharacterCodes2[CharacterCodes2["W"] = 87] = "W";
      CharacterCodes2[CharacterCodes2["X"] = 88] = "X";
      CharacterCodes2[CharacterCodes2["Y"] = 89] = "Y";
      CharacterCodes2[CharacterCodes2["Z"] = 90] = "Z";
      CharacterCodes2[CharacterCodes2["asterisk"] = 42] = "asterisk";
      CharacterCodes2[CharacterCodes2["backslash"] = 92] = "backslash";
      CharacterCodes2[CharacterCodes2["closeBrace"] = 125] = "closeBrace";
      CharacterCodes2[CharacterCodes2["closeBracket"] = 93] = "closeBracket";
      CharacterCodes2[CharacterCodes2["colon"] = 58] = "colon";
      CharacterCodes2[CharacterCodes2["comma"] = 44] = "comma";
      CharacterCodes2[CharacterCodes2["dot"] = 46] = "dot";
      CharacterCodes2[CharacterCodes2["doubleQuote"] = 34] = "doubleQuote";
      CharacterCodes2[CharacterCodes2["minus"] = 45] = "minus";
      CharacterCodes2[CharacterCodes2["openBrace"] = 123] = "openBrace";
      CharacterCodes2[CharacterCodes2["openBracket"] = 91] = "openBracket";
      CharacterCodes2[CharacterCodes2["plus"] = 43] = "plus";
      CharacterCodes2[CharacterCodes2["slash"] = 47] = "slash";
      CharacterCodes2[CharacterCodes2["formFeed"] = 12] = "formFeed";
      CharacterCodes2[CharacterCodes2["tab"] = 9] = "tab";
    })(CharacterCodes || (CharacterCodes = {}));
  }
});

// node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/string-intern.js
var cachedSpaces, maxCachedValues, cachedBreakLinesWithSpaces, supportedEols;
var init_string_intern = __esm({
  "node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/string-intern.js"() {
    "use strict";
    cachedSpaces = new Array(20).fill(0).map((_, index) => {
      return " ".repeat(index);
    });
    maxCachedValues = 200;
    cachedBreakLinesWithSpaces = {
      " ": {
        "\n": new Array(maxCachedValues).fill(0).map((_, index) => {
          return "\n" + " ".repeat(index);
        }),
        "\r": new Array(maxCachedValues).fill(0).map((_, index) => {
          return "\r" + " ".repeat(index);
        }),
        "\r\n": new Array(maxCachedValues).fill(0).map((_, index) => {
          return "\r\n" + " ".repeat(index);
        })
      },
      "	": {
        "\n": new Array(maxCachedValues).fill(0).map((_, index) => {
          return "\n" + "	".repeat(index);
        }),
        "\r": new Array(maxCachedValues).fill(0).map((_, index) => {
          return "\r" + "	".repeat(index);
        }),
        "\r\n": new Array(maxCachedValues).fill(0).map((_, index) => {
          return "\r\n" + "	".repeat(index);
        })
      }
    };
    supportedEols = ["\n", "\r", "\r\n"];
  }
});

// node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/format.js
function format(documentText, range, options) {
  let initialIndentLevel;
  let formatText;
  let formatTextStart;
  let rangeStart;
  let rangeEnd;
  if (range) {
    rangeStart = range.offset;
    rangeEnd = rangeStart + range.length;
    formatTextStart = rangeStart;
    while (formatTextStart > 0 && !isEOL(documentText, formatTextStart - 1)) {
      formatTextStart--;
    }
    let endOffset = rangeEnd;
    while (endOffset < documentText.length && !isEOL(documentText, endOffset)) {
      endOffset++;
    }
    formatText = documentText.substring(formatTextStart, endOffset);
    initialIndentLevel = computeIndentLevel(formatText, options);
  } else {
    formatText = documentText;
    initialIndentLevel = 0;
    formatTextStart = 0;
    rangeStart = 0;
    rangeEnd = documentText.length;
  }
  const eol = getEOL(options, documentText);
  const eolFastPathSupported = supportedEols.includes(eol);
  let numberLineBreaks = 0;
  let indentLevel = 0;
  let indentValue;
  if (options.insertSpaces) {
    indentValue = cachedSpaces[options.tabSize || 4] ?? repeat(cachedSpaces[1], options.tabSize || 4);
  } else {
    indentValue = "	";
  }
  const indentType = indentValue === "	" ? "	" : " ";
  let scanner = createScanner(formatText, false);
  let hasError = false;
  function newLinesAndIndent() {
    if (numberLineBreaks > 1) {
      return repeat(eol, numberLineBreaks) + repeat(indentValue, initialIndentLevel + indentLevel);
    }
    const amountOfSpaces = indentValue.length * (initialIndentLevel + indentLevel);
    if (!eolFastPathSupported || amountOfSpaces > cachedBreakLinesWithSpaces[indentType][eol].length) {
      return eol + repeat(indentValue, initialIndentLevel + indentLevel);
    }
    if (amountOfSpaces <= 0) {
      return eol;
    }
    return cachedBreakLinesWithSpaces[indentType][eol][amountOfSpaces];
  }
  function scanNext() {
    let token = scanner.scan();
    numberLineBreaks = 0;
    while (token === 15 || token === 14) {
      if (token === 14 && options.keepLines) {
        numberLineBreaks += 1;
      } else if (token === 14) {
        numberLineBreaks = 1;
      }
      token = scanner.scan();
    }
    hasError = token === 16 || scanner.getTokenError() !== 0;
    return token;
  }
  const editOperations = [];
  function addEdit(text, startOffset, endOffset) {
    if (!hasError && (!range || startOffset < rangeEnd && endOffset > rangeStart) && documentText.substring(startOffset, endOffset) !== text) {
      editOperations.push({ offset: startOffset, length: endOffset - startOffset, content: text });
    }
  }
  let firstToken = scanNext();
  if (options.keepLines && numberLineBreaks > 0) {
    addEdit(repeat(eol, numberLineBreaks), 0, 0);
  }
  if (firstToken !== 17) {
    let firstTokenStart = scanner.getTokenOffset() + formatTextStart;
    let initialIndent = indentValue.length * initialIndentLevel < 20 && options.insertSpaces ? cachedSpaces[indentValue.length * initialIndentLevel] : repeat(indentValue, initialIndentLevel);
    addEdit(initialIndent, formatTextStart, firstTokenStart);
  }
  while (firstToken !== 17) {
    let firstTokenEnd = scanner.getTokenOffset() + scanner.getTokenLength() + formatTextStart;
    let secondToken = scanNext();
    let replaceContent = "";
    let needsLineBreak = false;
    while (numberLineBreaks === 0 && (secondToken === 12 || secondToken === 13)) {
      let commentTokenStart = scanner.getTokenOffset() + formatTextStart;
      addEdit(cachedSpaces[1], firstTokenEnd, commentTokenStart);
      firstTokenEnd = scanner.getTokenOffset() + scanner.getTokenLength() + formatTextStart;
      needsLineBreak = secondToken === 12;
      replaceContent = needsLineBreak ? newLinesAndIndent() : "";
      secondToken = scanNext();
    }
    if (secondToken === 2) {
      if (firstToken !== 1) {
        indentLevel--;
      }
      ;
      if (options.keepLines && numberLineBreaks > 0 || !options.keepLines && firstToken !== 1) {
        replaceContent = newLinesAndIndent();
      } else if (options.keepLines) {
        replaceContent = cachedSpaces[1];
      }
    } else if (secondToken === 4) {
      if (firstToken !== 3) {
        indentLevel--;
      }
      ;
      if (options.keepLines && numberLineBreaks > 0 || !options.keepLines && firstToken !== 3) {
        replaceContent = newLinesAndIndent();
      } else if (options.keepLines) {
        replaceContent = cachedSpaces[1];
      }
    } else {
      switch (firstToken) {
        case 3:
        case 1:
          indentLevel++;
          if (options.keepLines && numberLineBreaks > 0 || !options.keepLines) {
            replaceContent = newLinesAndIndent();
          } else {
            replaceContent = cachedSpaces[1];
          }
          break;
        case 5:
          if (options.keepLines && numberLineBreaks > 0 || !options.keepLines) {
            replaceContent = newLinesAndIndent();
          } else {
            replaceContent = cachedSpaces[1];
          }
          break;
        case 12:
          replaceContent = newLinesAndIndent();
          break;
        case 13:
          if (numberLineBreaks > 0) {
            replaceContent = newLinesAndIndent();
          } else if (!needsLineBreak) {
            replaceContent = cachedSpaces[1];
          }
          break;
        case 6:
          if (options.keepLines && numberLineBreaks > 0) {
            replaceContent = newLinesAndIndent();
          } else if (!needsLineBreak) {
            replaceContent = cachedSpaces[1];
          }
          break;
        case 10:
          if (options.keepLines && numberLineBreaks > 0) {
            replaceContent = newLinesAndIndent();
          } else if (secondToken === 6 && !needsLineBreak) {
            replaceContent = "";
          }
          break;
        case 7:
        case 8:
        case 9:
        case 11:
        case 2:
        case 4:
          if (options.keepLines && numberLineBreaks > 0) {
            replaceContent = newLinesAndIndent();
          } else {
            if ((secondToken === 12 || secondToken === 13) && !needsLineBreak) {
              replaceContent = cachedSpaces[1];
            } else if (secondToken !== 5 && secondToken !== 17) {
              hasError = true;
            }
          }
          break;
        case 16:
          hasError = true;
          break;
      }
      if (numberLineBreaks > 0 && (secondToken === 12 || secondToken === 13)) {
        replaceContent = newLinesAndIndent();
      }
    }
    if (secondToken === 17) {
      if (options.keepLines && numberLineBreaks > 0) {
        replaceContent = newLinesAndIndent();
      } else {
        replaceContent = options.insertFinalNewline ? eol : "";
      }
    }
    const secondTokenStart = scanner.getTokenOffset() + formatTextStart;
    addEdit(replaceContent, firstTokenEnd, secondTokenStart);
    firstToken = secondToken;
  }
  return editOperations;
}
function repeat(s, count) {
  let result = "";
  for (let i = 0; i < count; i++) {
    result += s;
  }
  return result;
}
function computeIndentLevel(content, options) {
  let i = 0;
  let nChars = 0;
  const tabSize = options.tabSize || 4;
  while (i < content.length) {
    let ch = content.charAt(i);
    if (ch === cachedSpaces[1]) {
      nChars++;
    } else if (ch === "	") {
      nChars += tabSize;
    } else {
      break;
    }
    i++;
  }
  return Math.floor(nChars / tabSize);
}
function getEOL(options, text) {
  for (let i = 0; i < text.length; i++) {
    const ch = text.charAt(i);
    if (ch === "\r") {
      if (i + 1 < text.length && text.charAt(i + 1) === "\n") {
        return "\r\n";
      }
      return "\r";
    } else if (ch === "\n") {
      return "\n";
    }
  }
  return options && options.eol || "\n";
}
function isEOL(text, offset) {
  return "\r\n".indexOf(text.charAt(offset)) !== -1;
}
var init_format = __esm({
  "node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/format.js"() {
    "use strict";
    init_scanner();
    init_string_intern();
  }
});

// node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/parser.js
function parse(text, errors = [], options = ParseOptions.DEFAULT) {
  let currentProperty = null;
  let currentParent = [];
  const previousParents = [];
  function onValue(value) {
    if (Array.isArray(currentParent)) {
      currentParent.push(value);
    } else if (currentProperty !== null) {
      currentParent[currentProperty] = value;
    }
  }
  const visitor = {
    onObjectBegin: () => {
      const object = {};
      onValue(object);
      previousParents.push(currentParent);
      currentParent = object;
      currentProperty = null;
    },
    onObjectProperty: (name) => {
      currentProperty = name;
    },
    onObjectEnd: () => {
      currentParent = previousParents.pop();
    },
    onArrayBegin: () => {
      const array = [];
      onValue(array);
      previousParents.push(currentParent);
      currentParent = array;
      currentProperty = null;
    },
    onArrayEnd: () => {
      currentParent = previousParents.pop();
    },
    onLiteralValue: onValue,
    onError: (error, offset, length) => {
      errors.push({ error, offset, length });
    }
  };
  visit(text, visitor, options);
  return currentParent[0];
}
function parseTree(text, errors = [], options = ParseOptions.DEFAULT) {
  let currentParent = { type: "array", offset: -1, length: -1, children: [], parent: void 0 };
  function ensurePropertyComplete(endOffset) {
    if (currentParent.type === "property") {
      currentParent.length = endOffset - currentParent.offset;
      currentParent = currentParent.parent;
    }
  }
  function onValue(valueNode) {
    currentParent.children.push(valueNode);
    return valueNode;
  }
  const visitor = {
    onObjectBegin: (offset) => {
      currentParent = onValue({ type: "object", offset, length: -1, parent: currentParent, children: [] });
    },
    onObjectProperty: (name, offset, length) => {
      currentParent = onValue({ type: "property", offset, length: -1, parent: currentParent, children: [] });
      currentParent.children.push({ type: "string", value: name, offset, length, parent: currentParent });
    },
    onObjectEnd: (offset, length) => {
      ensurePropertyComplete(offset + length);
      currentParent.length = offset + length - currentParent.offset;
      currentParent = currentParent.parent;
      ensurePropertyComplete(offset + length);
    },
    onArrayBegin: (offset, length) => {
      currentParent = onValue({ type: "array", offset, length: -1, parent: currentParent, children: [] });
    },
    onArrayEnd: (offset, length) => {
      currentParent.length = offset + length - currentParent.offset;
      currentParent = currentParent.parent;
      ensurePropertyComplete(offset + length);
    },
    onLiteralValue: (value, offset, length) => {
      onValue({ type: getNodeType(value), offset, length, parent: currentParent, value });
      ensurePropertyComplete(offset + length);
    },
    onSeparator: (sep4, offset, length) => {
      if (currentParent.type === "property") {
        if (sep4 === ":") {
          currentParent.colonOffset = offset;
        } else if (sep4 === ",") {
          ensurePropertyComplete(offset);
        }
      }
    },
    onError: (error, offset, length) => {
      errors.push({ error, offset, length });
    }
  };
  visit(text, visitor, options);
  const result = currentParent.children[0];
  if (result) {
    delete result.parent;
  }
  return result;
}
function findNodeAtLocation(root, path) {
  if (!root) {
    return void 0;
  }
  let node = root;
  for (let segment of path) {
    if (typeof segment === "string") {
      if (node.type !== "object" || !Array.isArray(node.children)) {
        return void 0;
      }
      let found = false;
      for (const propertyNode of node.children) {
        if (Array.isArray(propertyNode.children) && propertyNode.children[0].value === segment && propertyNode.children.length === 2) {
          node = propertyNode.children[1];
          found = true;
          break;
        }
      }
      if (!found) {
        return void 0;
      }
    } else {
      const index = segment;
      if (node.type !== "array" || index < 0 || !Array.isArray(node.children) || index >= node.children.length) {
        return void 0;
      }
      node = node.children[index];
    }
  }
  return node;
}
function visit(text, visitor, options = ParseOptions.DEFAULT) {
  const _scanner = createScanner(text, false);
  const _jsonPath = [];
  let suppressedCallbacks = 0;
  function toNoArgVisit(visitFunction) {
    return visitFunction ? () => suppressedCallbacks === 0 && visitFunction(_scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter()) : () => true;
  }
  function toOneArgVisit(visitFunction) {
    return visitFunction ? (arg) => suppressedCallbacks === 0 && visitFunction(arg, _scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter()) : () => true;
  }
  function toOneArgVisitWithPath(visitFunction) {
    return visitFunction ? (arg) => suppressedCallbacks === 0 && visitFunction(arg, _scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter(), () => _jsonPath.slice()) : () => true;
  }
  function toBeginVisit(visitFunction) {
    return visitFunction ? () => {
      if (suppressedCallbacks > 0) {
        suppressedCallbacks++;
      } else {
        let cbReturn = visitFunction(_scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter(), () => _jsonPath.slice());
        if (cbReturn === false) {
          suppressedCallbacks = 1;
        }
      }
    } : () => true;
  }
  function toEndVisit(visitFunction) {
    return visitFunction ? () => {
      if (suppressedCallbacks > 0) {
        suppressedCallbacks--;
      }
      if (suppressedCallbacks === 0) {
        visitFunction(_scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter());
      }
    } : () => true;
  }
  const onObjectBegin = toBeginVisit(visitor.onObjectBegin), onObjectProperty = toOneArgVisitWithPath(visitor.onObjectProperty), onObjectEnd = toEndVisit(visitor.onObjectEnd), onArrayBegin = toBeginVisit(visitor.onArrayBegin), onArrayEnd = toEndVisit(visitor.onArrayEnd), onLiteralValue = toOneArgVisitWithPath(visitor.onLiteralValue), onSeparator = toOneArgVisit(visitor.onSeparator), onComment = toNoArgVisit(visitor.onComment), onError = toOneArgVisit(visitor.onError);
  const disallowComments = options && options.disallowComments;
  const allowTrailingComma = options && options.allowTrailingComma;
  function scanNext() {
    while (true) {
      const token = _scanner.scan();
      switch (_scanner.getTokenError()) {
        case 4:
          handleError(
            14
            /* ParseErrorCode.InvalidUnicode */
          );
          break;
        case 5:
          handleError(
            15
            /* ParseErrorCode.InvalidEscapeCharacter */
          );
          break;
        case 3:
          handleError(
            13
            /* ParseErrorCode.UnexpectedEndOfNumber */
          );
          break;
        case 1:
          if (!disallowComments) {
            handleError(
              11
              /* ParseErrorCode.UnexpectedEndOfComment */
            );
          }
          break;
        case 2:
          handleError(
            12
            /* ParseErrorCode.UnexpectedEndOfString */
          );
          break;
        case 6:
          handleError(
            16
            /* ParseErrorCode.InvalidCharacter */
          );
          break;
      }
      switch (token) {
        case 12:
        case 13:
          if (disallowComments) {
            handleError(
              10
              /* ParseErrorCode.InvalidCommentToken */
            );
          } else {
            onComment();
          }
          break;
        case 16:
          handleError(
            1
            /* ParseErrorCode.InvalidSymbol */
          );
          break;
        case 15:
        case 14:
          break;
        default:
          return token;
      }
    }
  }
  function handleError(error, skipUntilAfter = [], skipUntil = []) {
    onError(error);
    if (skipUntilAfter.length + skipUntil.length > 0) {
      let token = _scanner.getToken();
      while (token !== 17) {
        if (skipUntilAfter.indexOf(token) !== -1) {
          scanNext();
          break;
        } else if (skipUntil.indexOf(token) !== -1) {
          break;
        }
        token = scanNext();
      }
    }
  }
  function parseString(isValue) {
    const value = _scanner.getTokenValue();
    if (isValue) {
      onLiteralValue(value);
    } else {
      onObjectProperty(value);
      _jsonPath.push(value);
    }
    scanNext();
    return true;
  }
  function parseLiteral() {
    switch (_scanner.getToken()) {
      case 11:
        const tokenValue = _scanner.getTokenValue();
        let value = Number(tokenValue);
        if (isNaN(value)) {
          handleError(
            2
            /* ParseErrorCode.InvalidNumberFormat */
          );
          value = 0;
        }
        onLiteralValue(value);
        break;
      case 7:
        onLiteralValue(null);
        break;
      case 8:
        onLiteralValue(true);
        break;
      case 9:
        onLiteralValue(false);
        break;
      default:
        return false;
    }
    scanNext();
    return true;
  }
  function parseProperty() {
    if (_scanner.getToken() !== 10) {
      handleError(3, [], [
        2,
        5
        /* SyntaxKind.CommaToken */
      ]);
      return false;
    }
    parseString(false);
    if (_scanner.getToken() === 6) {
      onSeparator(":");
      scanNext();
      if (!parseValue()) {
        handleError(4, [], [
          2,
          5
          /* SyntaxKind.CommaToken */
        ]);
      }
    } else {
      handleError(5, [], [
        2,
        5
        /* SyntaxKind.CommaToken */
      ]);
    }
    _jsonPath.pop();
    return true;
  }
  function parseObject() {
    onObjectBegin();
    scanNext();
    let needsComma = false;
    while (_scanner.getToken() !== 2 && _scanner.getToken() !== 17) {
      if (_scanner.getToken() === 5) {
        if (!needsComma) {
          handleError(4, [], []);
        }
        onSeparator(",");
        scanNext();
        if (_scanner.getToken() === 2 && allowTrailingComma) {
          break;
        }
      } else if (needsComma) {
        handleError(6, [], []);
      }
      if (!parseProperty()) {
        handleError(4, [], [
          2,
          5
          /* SyntaxKind.CommaToken */
        ]);
      }
      needsComma = true;
    }
    onObjectEnd();
    if (_scanner.getToken() !== 2) {
      handleError(7, [
        2
        /* SyntaxKind.CloseBraceToken */
      ], []);
    } else {
      scanNext();
    }
    return true;
  }
  function parseArray() {
    onArrayBegin();
    scanNext();
    let isFirstElement = true;
    let needsComma = false;
    while (_scanner.getToken() !== 4 && _scanner.getToken() !== 17) {
      if (_scanner.getToken() === 5) {
        if (!needsComma) {
          handleError(4, [], []);
        }
        onSeparator(",");
        scanNext();
        if (_scanner.getToken() === 4 && allowTrailingComma) {
          break;
        }
      } else if (needsComma) {
        handleError(6, [], []);
      }
      if (isFirstElement) {
        _jsonPath.push(0);
        isFirstElement = false;
      } else {
        _jsonPath[_jsonPath.length - 1]++;
      }
      if (!parseValue()) {
        handleError(4, [], [
          4,
          5
          /* SyntaxKind.CommaToken */
        ]);
      }
      needsComma = true;
    }
    onArrayEnd();
    if (!isFirstElement) {
      _jsonPath.pop();
    }
    if (_scanner.getToken() !== 4) {
      handleError(8, [
        4
        /* SyntaxKind.CloseBracketToken */
      ], []);
    } else {
      scanNext();
    }
    return true;
  }
  function parseValue() {
    switch (_scanner.getToken()) {
      case 3:
        return parseArray();
      case 1:
        return parseObject();
      case 10:
        return parseString(true);
      default:
        return parseLiteral();
    }
  }
  scanNext();
  if (_scanner.getToken() === 17) {
    if (options.allowEmptyContent) {
      return true;
    }
    handleError(4, [], []);
    return false;
  }
  if (!parseValue()) {
    handleError(4, [], []);
    return false;
  }
  if (_scanner.getToken() !== 17) {
    handleError(9, [], []);
  }
  return true;
}
function getNodeType(value) {
  switch (typeof value) {
    case "boolean":
      return "boolean";
    case "number":
      return "number";
    case "string":
      return "string";
    case "object": {
      if (!value) {
        return "null";
      } else if (Array.isArray(value)) {
        return "array";
      }
      return "object";
    }
    default:
      return "null";
  }
}
var ParseOptions;
var init_parser = __esm({
  "node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/parser.js"() {
    "use strict";
    init_scanner();
    (function(ParseOptions2) {
      ParseOptions2.DEFAULT = {
        allowTrailingComma: false
      };
    })(ParseOptions || (ParseOptions = {}));
  }
});

// node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/edit.js
function setProperty(text, originalPath, value, options) {
  const path = originalPath.slice();
  const errors = [];
  const root = parseTree(text, errors);
  let parent = void 0;
  let lastSegment = void 0;
  while (path.length > 0) {
    lastSegment = path.pop();
    parent = findNodeAtLocation(root, path);
    if (parent === void 0 && value !== void 0) {
      if (typeof lastSegment === "string") {
        value = { [lastSegment]: value };
      } else {
        value = [value];
      }
    } else {
      break;
    }
  }
  if (!parent) {
    if (value === void 0) {
      throw new Error("Can not delete in empty document");
    }
    return withFormatting(text, { offset: root ? root.offset : 0, length: root ? root.length : 0, content: JSON.stringify(value) }, options);
  } else if (parent.type === "object" && typeof lastSegment === "string" && Array.isArray(parent.children)) {
    const existing = findNodeAtLocation(parent, [lastSegment]);
    if (existing !== void 0) {
      if (value === void 0) {
        if (!existing.parent) {
          throw new Error("Malformed AST");
        }
        const propertyIndex = parent.children.indexOf(existing.parent);
        let removeBegin;
        let removeEnd = existing.parent.offset + existing.parent.length;
        if (propertyIndex > 0) {
          let previous = parent.children[propertyIndex - 1];
          removeBegin = previous.offset + previous.length;
        } else {
          removeBegin = parent.offset + 1;
          if (parent.children.length > 1) {
            let next = parent.children[1];
            removeEnd = next.offset;
          }
        }
        return withFormatting(text, { offset: removeBegin, length: removeEnd - removeBegin, content: "" }, options);
      } else {
        return withFormatting(text, { offset: existing.offset, length: existing.length, content: JSON.stringify(value) }, options);
      }
    } else {
      if (value === void 0) {
        return [];
      }
      const newProperty = `${JSON.stringify(lastSegment)}: ${JSON.stringify(value)}`;
      const index = options.getInsertionIndex ? options.getInsertionIndex(parent.children.map((p) => p.children[0].value)) : parent.children.length;
      let edit;
      if (index > 0) {
        let previous = parent.children[index - 1];
        edit = { offset: previous.offset + previous.length, length: 0, content: "," + newProperty };
      } else if (parent.children.length === 0) {
        edit = { offset: parent.offset + 1, length: 0, content: newProperty };
      } else {
        edit = { offset: parent.offset + 1, length: 0, content: newProperty + "," };
      }
      return withFormatting(text, edit, options);
    }
  } else if (parent.type === "array" && typeof lastSegment === "number" && Array.isArray(parent.children)) {
    const insertIndex = lastSegment;
    if (insertIndex === -1) {
      const newProperty = `${JSON.stringify(value)}`;
      let edit;
      if (parent.children.length === 0) {
        edit = { offset: parent.offset + 1, length: 0, content: newProperty };
      } else {
        const previous = parent.children[parent.children.length - 1];
        edit = { offset: previous.offset + previous.length, length: 0, content: "," + newProperty };
      }
      return withFormatting(text, edit, options);
    } else if (value === void 0 && parent.children.length >= 0) {
      const removalIndex = lastSegment;
      const toRemove = parent.children[removalIndex];
      let edit;
      if (parent.children.length === 1) {
        edit = { offset: parent.offset + 1, length: parent.length - 2, content: "" };
      } else if (parent.children.length - 1 === removalIndex) {
        let previous = parent.children[removalIndex - 1];
        let offset = previous.offset + previous.length;
        let parentEndOffset = parent.offset + parent.length;
        edit = { offset, length: parentEndOffset - 2 - offset, content: "" };
      } else {
        edit = { offset: toRemove.offset, length: parent.children[removalIndex + 1].offset - toRemove.offset, content: "" };
      }
      return withFormatting(text, edit, options);
    } else if (value !== void 0) {
      let edit;
      const newProperty = `${JSON.stringify(value)}`;
      if (!options.isArrayInsertion && parent.children.length > lastSegment) {
        const toModify = parent.children[lastSegment];
        edit = { offset: toModify.offset, length: toModify.length, content: newProperty };
      } else if (parent.children.length === 0 || lastSegment === 0) {
        edit = { offset: parent.offset + 1, length: 0, content: parent.children.length === 0 ? newProperty : newProperty + "," };
      } else {
        const index = lastSegment > parent.children.length ? parent.children.length : lastSegment;
        const previous = parent.children[index - 1];
        edit = { offset: previous.offset + previous.length, length: 0, content: "," + newProperty };
      }
      return withFormatting(text, edit, options);
    } else {
      throw new Error(`Can not ${value === void 0 ? "remove" : options.isArrayInsertion ? "insert" : "modify"} Array index ${insertIndex} as length is not sufficient`);
    }
  } else {
    throw new Error(`Can not add ${typeof lastSegment !== "number" ? "index" : "property"} to parent of type ${parent.type}`);
  }
}
function withFormatting(text, edit, options) {
  if (!options.formattingOptions) {
    return [edit];
  }
  let newText = applyEdit(text, edit);
  let begin = edit.offset;
  let end = edit.offset + edit.content.length;
  if (edit.length === 0 || edit.content.length === 0) {
    while (begin > 0 && !isEOL(newText, begin - 1)) {
      begin--;
    }
    while (end < newText.length && !isEOL(newText, end)) {
      end++;
    }
  }
  const edits = format(newText, { offset: begin, length: end - begin }, { ...options.formattingOptions, keepLines: false });
  for (let i = edits.length - 1; i >= 0; i--) {
    const edit2 = edits[i];
    newText = applyEdit(newText, edit2);
    begin = Math.min(begin, edit2.offset);
    end = Math.max(end, edit2.offset + edit2.length);
    end += edit2.content.length - edit2.length;
  }
  const editLength = text.length - (newText.length - end) - begin;
  return [{ offset: begin, length: editLength, content: newText.substring(begin, end) }];
}
function applyEdit(text, edit) {
  return text.substring(0, edit.offset) + edit.content + text.substring(edit.offset + edit.length);
}
var init_edit = __esm({
  "node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/impl/edit.js"() {
    "use strict";
    init_format();
    init_parser();
  }
});

// node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/main.js
function printParseErrorCode(code) {
  switch (code) {
    case 1:
      return "InvalidSymbol";
    case 2:
      return "InvalidNumberFormat";
    case 3:
      return "PropertyNameExpected";
    case 4:
      return "ValueExpected";
    case 5:
      return "ColonExpected";
    case 6:
      return "CommaExpected";
    case 7:
      return "CloseBraceExpected";
    case 8:
      return "CloseBracketExpected";
    case 9:
      return "EndOfFileExpected";
    case 10:
      return "InvalidCommentToken";
    case 11:
      return "UnexpectedEndOfComment";
    case 12:
      return "UnexpectedEndOfString";
    case 13:
      return "UnexpectedEndOfNumber";
    case 14:
      return "InvalidUnicode";
    case 15:
      return "InvalidEscapeCharacter";
    case 16:
      return "InvalidCharacter";
  }
  return "<unknown ParseErrorCode>";
}
function modify(text, path, value, options) {
  return setProperty(text, path, value, options);
}
function applyEdits(text, edits) {
  let sortedEdits = edits.slice(0).sort((a, b) => {
    const diff = a.offset - b.offset;
    if (diff === 0) {
      return a.length - b.length;
    }
    return diff;
  });
  let lastModifiedOffset = text.length;
  for (let i = sortedEdits.length - 1; i >= 0; i--) {
    let e = sortedEdits[i];
    if (e.offset + e.length <= lastModifiedOffset) {
      text = applyEdit(text, e);
    } else {
      throw new Error("Overlapping edit");
    }
    lastModifiedOffset = e.offset;
  }
  return text;
}
var ScanError, SyntaxKind, parse2, ParseErrorCode;
var init_main = __esm({
  "node_modules/.pnpm/jsonc-parser@3.3.1/node_modules/jsonc-parser/lib/esm/main.js"() {
    "use strict";
    init_format();
    init_edit();
    init_scanner();
    init_parser();
    (function(ScanError2) {
      ScanError2[ScanError2["None"] = 0] = "None";
      ScanError2[ScanError2["UnexpectedEndOfComment"] = 1] = "UnexpectedEndOfComment";
      ScanError2[ScanError2["UnexpectedEndOfString"] = 2] = "UnexpectedEndOfString";
      ScanError2[ScanError2["UnexpectedEndOfNumber"] = 3] = "UnexpectedEndOfNumber";
      ScanError2[ScanError2["InvalidUnicode"] = 4] = "InvalidUnicode";
      ScanError2[ScanError2["InvalidEscapeCharacter"] = 5] = "InvalidEscapeCharacter";
      ScanError2[ScanError2["InvalidCharacter"] = 6] = "InvalidCharacter";
    })(ScanError || (ScanError = {}));
    (function(SyntaxKind2) {
      SyntaxKind2[SyntaxKind2["OpenBraceToken"] = 1] = "OpenBraceToken";
      SyntaxKind2[SyntaxKind2["CloseBraceToken"] = 2] = "CloseBraceToken";
      SyntaxKind2[SyntaxKind2["OpenBracketToken"] = 3] = "OpenBracketToken";
      SyntaxKind2[SyntaxKind2["CloseBracketToken"] = 4] = "CloseBracketToken";
      SyntaxKind2[SyntaxKind2["CommaToken"] = 5] = "CommaToken";
      SyntaxKind2[SyntaxKind2["ColonToken"] = 6] = "ColonToken";
      SyntaxKind2[SyntaxKind2["NullKeyword"] = 7] = "NullKeyword";
      SyntaxKind2[SyntaxKind2["TrueKeyword"] = 8] = "TrueKeyword";
      SyntaxKind2[SyntaxKind2["FalseKeyword"] = 9] = "FalseKeyword";
      SyntaxKind2[SyntaxKind2["StringLiteral"] = 10] = "StringLiteral";
      SyntaxKind2[SyntaxKind2["NumericLiteral"] = 11] = "NumericLiteral";
      SyntaxKind2[SyntaxKind2["LineCommentTrivia"] = 12] = "LineCommentTrivia";
      SyntaxKind2[SyntaxKind2["BlockCommentTrivia"] = 13] = "BlockCommentTrivia";
      SyntaxKind2[SyntaxKind2["LineBreakTrivia"] = 14] = "LineBreakTrivia";
      SyntaxKind2[SyntaxKind2["Trivia"] = 15] = "Trivia";
      SyntaxKind2[SyntaxKind2["Unknown"] = 16] = "Unknown";
      SyntaxKind2[SyntaxKind2["EOF"] = 17] = "EOF";
    })(SyntaxKind || (SyntaxKind = {}));
    parse2 = parse;
    (function(ParseErrorCode2) {
      ParseErrorCode2[ParseErrorCode2["InvalidSymbol"] = 1] = "InvalidSymbol";
      ParseErrorCode2[ParseErrorCode2["InvalidNumberFormat"] = 2] = "InvalidNumberFormat";
      ParseErrorCode2[ParseErrorCode2["PropertyNameExpected"] = 3] = "PropertyNameExpected";
      ParseErrorCode2[ParseErrorCode2["ValueExpected"] = 4] = "ValueExpected";
      ParseErrorCode2[ParseErrorCode2["ColonExpected"] = 5] = "ColonExpected";
      ParseErrorCode2[ParseErrorCode2["CommaExpected"] = 6] = "CommaExpected";
      ParseErrorCode2[ParseErrorCode2["CloseBraceExpected"] = 7] = "CloseBraceExpected";
      ParseErrorCode2[ParseErrorCode2["CloseBracketExpected"] = 8] = "CloseBracketExpected";
      ParseErrorCode2[ParseErrorCode2["EndOfFileExpected"] = 9] = "EndOfFileExpected";
      ParseErrorCode2[ParseErrorCode2["InvalidCommentToken"] = 10] = "InvalidCommentToken";
      ParseErrorCode2[ParseErrorCode2["UnexpectedEndOfComment"] = 11] = "UnexpectedEndOfComment";
      ParseErrorCode2[ParseErrorCode2["UnexpectedEndOfString"] = 12] = "UnexpectedEndOfString";
      ParseErrorCode2[ParseErrorCode2["UnexpectedEndOfNumber"] = 13] = "UnexpectedEndOfNumber";
      ParseErrorCode2[ParseErrorCode2["InvalidUnicode"] = 14] = "InvalidUnicode";
      ParseErrorCode2[ParseErrorCode2["InvalidEscapeCharacter"] = 15] = "InvalidEscapeCharacter";
      ParseErrorCode2[ParseErrorCode2["InvalidCharacter"] = 16] = "InvalidCharacter";
    })(ParseErrorCode || (ParseErrorCode = {}));
  }
});

// src/fs-atomic.ts
import { randomBytes } from "crypto";
import { closeSync, openSync, realpathSync, renameSync, rmSync, statSync, writeSync } from "fs";
function writeFileAtomic(path, content, mode = 420) {
  const tmp = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  const fd = openSync(tmp, "wx", mode);
  try {
    try {
      if (typeof content === "string") writeSync(fd, content);
      else for (let at = 0; at < content.length; ) at += writeSync(fd, content, at, content.length - at);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, path);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}
function rewriteFileAtomic(path, content, mode = 420) {
  let target = path;
  let keep = mode;
  try {
    target = realpathSync(path);
    keep = statSync(target).mode & 511;
  } catch {
  }
  writeFileAtomic(target, content, keep);
}
var init_fs_atomic = __esm({
  "src/fs-atomic.ts"() {
    "use strict";
  }
});

// src/engine/allowlist.ts
import { createHash } from "crypto";
function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}
function isAllowedValue(secret, allowlist) {
  if (!allowlist?.sha256?.length) return false;
  const h = sha256(secret);
  return allowlist.sha256.includes(h);
}
function isDisabledRule(ruleId, allowlist) {
  return allowlist?.rules?.includes(ruleId) ?? false;
}
function sequence(inner, limit) {
  const m = SEQUENCE.exec(inner);
  if (!m) return void 0;
  const numeric = m[1] !== void 0;
  const from = numeric ? Number(m[1]) : m[3].charCodeAt(0);
  const to = numeric ? Number(m[2]) : m[4].charCodeAt(0);
  const step = Math.abs(Number(m[5] ?? 1)) || 1;
  const dir = from <= to ? 1 : -1;
  const out = [];
  for (let v = from; dir > 0 ? v <= to : v >= to; v += dir * step) {
    out.push(numeric ? String(v) : String.fromCharCode(v));
    if (out.length > limit) break;
  }
  return out;
}
function expandBraces(text, opts = {}) {
  const limit = opts.limit ?? 64;
  const open = text.indexOf("{");
  if (open === -1) return [text];
  let depth = 0;
  const commas = [];
  let close = -1;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === "{") depth++;
    else if (c === "}" && --depth === 0) {
      close = i;
      break;
    } else if (c === "," && depth === 1) commas.push(i);
  }
  if (close === -1) return [text];
  const head = text.slice(0, open);
  const tail = text.slice(close + 1);
  let alternatives;
  if (commas.length > 0) {
    const bounds = [open, ...commas, close];
    alternatives = bounds.slice(0, -1).map((b, k) => text.slice(b + 1, bounds[k + 1]));
  } else {
    const seq = opts.sequences ? sequence(text.slice(open + 1, close), limit) : void 0;
    if (!seq) return expandBraces(tail, opts).map((t) => text.slice(0, close + 1) + t);
    alternatives = seq;
  }
  const out = [];
  for (const alt of alternatives) {
    for (const t of expandBraces(`${head}${alt}${tail}`, opts)) {
      out.push(t);
      if (out.length > limit) return out;
    }
  }
  return out;
}
function tokenizeGlob(glob) {
  const tokens = [];
  for (let i = 0; i < glob.length; ) {
    const c = glob[i];
    if (c === "*" && glob[i + 1] === "*") {
      if (glob[i + 2] === "/") {
        tokens.push({ t: "segments" });
        i += 3;
      } else {
        tokens.push({ t: "any" });
        i += 2;
      }
    } else if (c === "*") {
      tokens.push({ t: "star" });
      i++;
    } else if (c === "?") {
      tokens.push({ t: "one" });
      i++;
    } else {
      tokens.push({ t: "lit", c });
      i++;
    }
  }
  return tokens;
}
function matchTokens(tokens, path) {
  const n = path.length;
  let next = new Uint8Array(n + 2);
  let cur = new Uint8Array(n + 2);
  next[n] = 1;
  for (let i = tokens.length - 1; i >= 0; i--) {
    const tok = tokens[i];
    cur.fill(0);
    let slashAhead = 0;
    for (let j = n; j >= 0; j--) {
      const ch = path[j];
      switch (tok.t) {
        case "lit":
          cur[j] = j < n && ch === tok.c ? next[j + 1] : 0;
          break;
        case "one":
          cur[j] = j < n && ch !== "/" ? next[j + 1] : 0;
          break;
        case "star":
          cur[j] = next[j] || (j < n && ch !== "/" ? cur[j + 1] : 0);
          break;
        case "any":
          cur[j] = next[j] || (j < n ? cur[j + 1] : 0);
          break;
        case "segments":
          if (j < n && ch === "/" && next[j + 1]) slashAhead = 1;
          cur[j] = next[j] || slashAhead;
          break;
      }
    }
    [next, cur] = [cur, next];
  }
  return next[0] === 1;
}
function pathMatchesGlob(path, glob, caseInsensitive = false) {
  const key = `${caseInsensitive ? "i" : "s"}${glob}`;
  let alternatives = GLOB_CACHE.get(key);
  if (!alternatives) {
    const expanded = expandBraces(caseInsensitive ? glob.toLowerCase() : glob).slice(0, 64).flatMap((g) => g.endsWith("/**") ? [g, g.slice(0, -3)] : [g]);
    alternatives = expanded.map(tokenizeGlob);
    if (GLOB_CACHE.size > 512) GLOB_CACHE.clear();
    GLOB_CACHE.set(key, alternatives);
  }
  const subject = caseInsensitive ? path.toLowerCase() : path;
  return alternatives.some((tokens) => matchTokens(tokens, subject));
}
function isAllowedPath(path, allowlist) {
  if (!path || !allowlist?.paths?.length) return false;
  return allowlist.paths.some((g) => pathMatchesGlob(path, g));
}
var SEQUENCE, GLOB_CACHE;
var init_allowlist = __esm({
  "src/engine/allowlist.ts"() {
    "use strict";
    SEQUENCE = /^(?:(-?\d+)\.\.(-?\d+)|([A-Za-z])\.\.([A-Za-z]))(?:\.\.(-?\d+))?$/;
    GLOB_CACHE = /* @__PURE__ */ new Map();
  }
});

// src/shell-paths.ts
import { readdirSync } from "fs";
import { homedir } from "os";
import { basename, dirname, isAbsolute, join, resolve } from "path";
function aliasOf(spec, file) {
  const dest = spec.dest.replaceAll("{}", spec.perFileDir ? `./${basename(file)}` : file);
  const abs = spec.perFileDir ? resolve(dirname(file), dest) : dest;
  if (spec.dest.includes("{}")) return abs;
  return spec.dest.endsWith("/") || isDirectory(abs) ? join(abs, basename(file)) : abs;
}
function matchParen(s, start) {
  let depth = 1;
  let i = start;
  while (i < s.length) {
    const c = s[i];
    if (c === "\\") i += 2;
    else if (c === "'") {
      const end = s.indexOf("'", i + 1);
      i = end === -1 ? s.length : end + 1;
    } else if (c === '"') {
      i++;
      while (i < s.length && s[i] !== '"') i += s[i] === "\\" ? 2 : 1;
      i++;
    } else if (c === "(") {
      depth++;
      i++;
    } else if (c === ")") {
      if (--depth === 0) return i + 1;
      i++;
    } else i++;
  }
  return s.length;
}
function matchBacktick(s, start) {
  let i = start;
  while (i < s.length && s[i] !== "`") i += s[i] === "\\" ? 2 : 1;
  return Math.min(i + 1, s.length);
}
function innerSubstitutions(text) {
  const out = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "$" && text[i + 1] === "(" && text[i + 2] !== "(") {
      const end = matchParen(text, i + 2);
      out.push(text.slice(i + 2, end - 1));
      i = end - 1;
    } else if (text[i] === "`") {
      const end = matchBacktick(text, i + 1);
      out.push(text.slice(i + 1, end - 1));
      i = end - 1;
    }
  }
  return out;
}
function ansiC(s, start) {
  let text = "";
  let cut = false;
  let i = start;
  const add = (ch) => {
    if (ch === "\0") cut = true;
    if (!cut) text += ch;
  };
  while (i < s.length && s[i] !== "'") {
    if (s[i] !== "\\") {
      add(s[i]);
      i++;
      continue;
    }
    const n = s[i + 1] ?? "";
    const hex = /^x([0-9a-fA-F]{1,2})/.exec(s.slice(i + 1));
    const uni = /^[uU]([0-9a-fA-F]{1,8})/.exec(s.slice(i + 1));
    const oct = /^([0-7]{1,3})/.exec(s.slice(i + 1));
    if (hex) {
      add(String.fromCharCode(Number.parseInt(hex[1], 16)));
      i += 1 + hex[0].length;
    } else if (uni) {
      add(String.fromCodePoint(Math.min(Number.parseInt(uni[1], 16), 1114111)));
      i += 1 + uni[0].length;
    } else if (oct) {
      add(String.fromCharCode(Number.parseInt(oct[1], 8)));
      i += 1 + oct[0].length;
    } else {
      add(ANSI_ESCAPES[n] ?? n);
      i += 2;
    }
  }
  return { text, end: Math.min(i + 1, s.length) };
}
function tokenize(command, opts) {
  const st = { commands: [], substitutions: [], dynamic: [], structure: [] };
  const fresh = () => ({ words: [], redirects: [], stdinLiteral: false });
  let cur = fresh();
  let word = "";
  let inWord = false;
  let glob = false;
  let brace = false;
  let quoted = false;
  let pendingRedirect;
  const heredocs = [];
  let i = 0;
  const substitution = (text) => {
    st.substitutions.push({ text, at: st.commands.length });
  };
  const endWord = () => {
    if (!inWord) return;
    const w = { text: word, glob, brace, ...quoted ? { quoted: true } : {} };
    if (pendingRedirect) {
      cur.redirects.push({ op: pendingRedirect, target: w });
      if (pendingRedirect === "<<" || pendingRedirect === "<<-") {
        heredocs.push({ delim: word.replaceAll(DYN, ""), strip: pendingRedirect === "<<-", quoted, owner: st.commands.length });
        cur.stdinLiteral = true;
      }
      if (pendingRedirect === "<<<") {
        cur.stdinLiteral = true;
        cur.stdinText = `${cur.stdinText ?? ""}${word}
`;
      }
      pendingRedirect = void 0;
    } else cur.words.push(w);
    word = "";
    inWord = false;
    glob = false;
    brace = false;
    quoted = false;
  };
  const endCommand = () => {
    endWord();
    if (cur.words.length > 0 || cur.redirects.length > 0) {
      st.structure.push({ type: "cmd", index: st.commands.length });
      st.commands.push(cur);
    }
    cur = fresh();
  };
  const positional = (name) => opts.positional && /^\d+$/.test(name) ? opts.positional[Number(name)] ?? "" : void 0;
  const expandVar = (name) => {
    if (name === "HOME") return homedir();
    if (name === "PWD" && opts.cwd !== void 0) return opts.cwd;
    const p = positional(name);
    if (p !== void 0) return p;
    st.dynamic.push(`$${name}`);
    return DYN;
  };
  const allArgs = (joined) => {
    const args = opts.positional.slice(1);
    if (joined || args.length === 0) {
      word += args.join(" ");
      return;
    }
    word += args[0];
    for (const a of args.slice(1)) {
      inWord = true;
      const wasQuoted = quoted;
      endWord();
      word = a;
      inWord = true;
      quoted = wasQuoted;
    }
  };
  while (i < command.length) {
    const c = command[i];
    if (c === "\n") {
      endWord();
      if (heredocs.length > 0) {
        endCommand();
        st.structure.push({ type: "op", op: "\n" });
        i++;
        for (const h of heredocs.splice(0)) {
          const body = [];
          while (i < command.length) {
            const nl = command.indexOf("\n", i);
            const line = command.slice(i, nl === -1 ? command.length : nl);
            i = nl === -1 ? command.length : nl + 1;
            if ((h.strip ? line.replace(/^\t+/, "") : line) === h.delim) break;
            body.push(line);
            if (!h.quoted) for (const text of innerSubstitutions(line)) st.substitutions.push({ text, at: h.owner });
          }
          const owner = st.commands[h.owner];
          if (owner) owner.stdinText = `${owner.stdinText ?? ""}${body.join("\n")}
`;
        }
        continue;
      }
    }
    if (c === " " || c === "	") {
      endWord();
      i++;
    } else if (c === "#" && !inWord) {
      const nl = command.indexOf("\n", i);
      i = nl === -1 ? command.length : nl;
    } else if (c === "\\") {
      if (command[i + 1] === "\n") {
        i += 2;
      } else {
        word += command[i + 1] ?? "";
        inWord = true;
        quoted = true;
        i += 2;
      }
    } else if (c === "'") {
      const end = command.indexOf("'", i + 1);
      word += command.slice(i + 1, end === -1 ? command.length : end);
      inWord = true;
      quoted = true;
      i = end === -1 ? command.length : end + 1;
    } else if (c === '"') {
      inWord = true;
      quoted = true;
      i++;
      while (i < command.length && command[i] !== '"') {
        const d = command[i];
        if (d === "\\" && i + 1 < command.length && '"\\$`\n'.includes(command[i + 1])) {
          if (command[i + 1] !== "\n") word += command[i + 1];
          i += 2;
        } else if (d === "$" && command[i + 1] === "(") {
          const end = matchParen(command, i + 2);
          substitution(command.slice(i + 2, end - 1));
          st.dynamic.push("$(\u2026)");
          word += DYN;
          i = end;
        } else if (d === "`") {
          const end = matchBacktick(command, i + 1);
          substitution(command.slice(i + 1, end - 1));
          st.dynamic.push("`\u2026`");
          word += DYN;
          i = end;
        } else if (d === "$" && command[i + 1] === "{") {
          const end = command.indexOf("}", i);
          word += expandVar(command.slice(i + 2, end === -1 ? command.length : end));
          i = end === -1 ? command.length : end + 1;
        } else if (d === "$" && VAR_RE.test(command.slice(i + 1))) {
          const name = VAR_RE.exec(command.slice(i + 1))[0];
          word += expandVar(name);
          i += 1 + name.length;
        } else if (d === "$" && opts.positional && /^[0-9@*]/.test(command[i + 1] ?? "")) {
          const p = command[i + 1];
          if (p === "@" || p === "*") allArgs(p === "*");
          else word += positional(p);
          i += 2;
        } else {
          word += d;
          i++;
        }
      }
      i++;
    } else if (c === "$" && command[i + 1] === "'") {
      const { text, end } = ansiC(command, i + 2);
      word += text;
      inWord = true;
      quoted = true;
      i = end;
    } else if (c === "$" && command[i + 1] === '"') {
      i++;
    } else if (c === "$" && command[i + 1] === "(") {
      const arithmetic = command[i + 2] === "(";
      const end = matchParen(command, i + 2);
      if (!arithmetic) substitution(command.slice(i + 2, end - 1));
      else for (const text of innerSubstitutions(command.slice(i + 3, end - 2))) substitution(text);
      st.dynamic.push(arithmetic ? "$((\u2026))" : "$(\u2026)");
      word += DYN;
      inWord = true;
      i = end;
    } else if (c === "$" && command[i + 1] === "{") {
      const end = command.indexOf("}", i);
      word += expandVar(command.slice(i + 2, end === -1 ? command.length : end));
      inWord = true;
      i = end === -1 ? command.length : end + 1;
    } else if (c === "$" && VAR_RE.test(command.slice(i + 1))) {
      const name = VAR_RE.exec(command.slice(i + 1))[0];
      word += expandVar(name);
      inWord = true;
      i += 1 + name.length;
    } else if (c === "$" && opts.positional && /^[0-9@*]/.test(command[i + 1] ?? "")) {
      const p = command[i + 1];
      inWord = true;
      if (p === "@" || p === "*") allArgs(false);
      else word += positional(p);
      i += 2;
    } else if (c === "$" && /^[0-9@*#?$!-]/.test(command[i + 1] ?? "")) {
      st.dynamic.push(`$${command[i + 1]}`);
      word += DYN;
      inWord = true;
      i += 2;
    } else if (c === "`") {
      const end = matchBacktick(command, i + 1);
      substitution(command.slice(i + 1, end - 1));
      st.dynamic.push("`\u2026`");
      word += DYN;
      inWord = true;
      i = end;
    } else if ((c === "<" || c === ">") && command[i + 1] === "(") {
      endWord();
      const end = matchParen(command, i + 2);
      substitution(command.slice(i + 2, end - 1));
      i = end;
    } else if (c === "<" || c === ">" || c === "&" && command[i + 1] === ">") {
      if (inWord && /^\d+$/.test(word)) {
        word = "";
        inWord = false;
      }
      endWord();
      const op = /^(?:&>>|&>|<<<|<<-|<<|>>|>\||>&|<&|<>|<|>)/.exec(command.slice(i))[0];
      i += op.length;
      if ((op === ">&" || op === "<&") && /^\s*(?:\d+|-)(?=\s|$|[;&|)])/.test(command.slice(i))) {
        i += /^\s*(?:\d+|-)/.exec(command.slice(i))[0].length;
        continue;
      }
      pendingRedirect = op === ">&" ? ">" : op === "<&" ? "<" : op;
    } else if (c === "(" && command[i + 1] === "(" && !inWord && cur.words.length === 0) {
      endCommand();
      const end = matchParen(command, i + 1);
      for (const text of innerSubstitutions(command.slice(i + 2, Math.max(i + 2, end - 2)))) substitution(text);
      i = end;
    } else if (SEP_CHARS.has(c)) {
      endCommand();
      const twice = (c === "&" || c === "|" || c === ";") && command[i + 1] === c;
      if (c === "(") st.structure.push({ type: "open" });
      else if (c === ")") st.structure.push({ type: "close" });
      else if (c === "&") st.structure.push({ type: "op", op: twice ? "&&" : "&" });
      else if (c === "|") st.structure.push({ type: "op", op: twice ? "||" : "|" });
      else st.structure.push({ type: "op", op: c === ";" ? ";" : "\n" });
      i += twice ? 2 : 1;
    } else {
      if (c === "*" || c === "?" || c === "[") glob = true;
      if (c === "{") brace = true;
      word += c;
      inWord = true;
      i++;
    }
  }
  endCommand();
  return st;
}
function segmentRegex(segment) {
  let re = "";
  for (let i = 0; i < segment.length; i++) {
    const c = segment[i];
    if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else if (c === "[") {
      const end = segment.indexOf("]", i + 2);
      if (end === -1) re += "\\[";
      else {
        re += `[${segment.slice(i + 1, end).replace(/^!/, "^").replaceAll("\\", "\\\\")}]`;
        i = end;
      }
    } else re += c.replace(/[.+^${}()|\\]/g, "\\$&");
  }
  try {
    return new RegExp(`^${re}$`);
  } catch {
    return /(?!)/;
  }
}
function expandGlob(absPattern) {
  const parts = absPattern.split("/").filter((p, idx) => p !== "" || idx === 0);
  let frontier = [parts[0] === "" ? "/" : parts[0]];
  for (const part of parts.slice(1)) {
    const next = [];
    const isGlob = /[*?[]/.test(part);
    const re = isGlob ? segmentRegex(part.replaceAll("**", "*")) : void 0;
    for (const dir of frontier) {
      if (!re) {
        next.push(join(dir, part));
        continue;
      }
      let entries;
      try {
        entries = readdirSync(dir);
      } catch {
        continue;
      }
      for (const name of entries) {
        if (name.startsWith(".") && !part.startsWith(".")) continue;
        if (re.test(name)) next.push(join(dir, name));
        if (next.length > GLOB_LIMIT) return { matches: [], overflow: true };
      }
    }
    frontier = next;
  }
  return { matches: frontier.filter((p) => exists(p)), overflow: false };
}
function resolveWord(w, cwd, out) {
  let variants = [w.text];
  if (w.brace) {
    variants = expandBraces(w.text, { limit: BRACE_LIMIT, sequences: true });
    if (variants.length > BRACE_LIMIT) {
      out.dynamic.push(`brace expansion past ${BRACE_LIMIT} words`);
      variants = variants.slice(0, BRACE_LIMIT);
    }
  }
  const result = [];
  const nameOnly = (tail) => {
    const name = tail.replace(/^\/+/, "");
    if (name !== "") result.push({ type: "name", name });
  };
  for (const v of variants) {
    if (v.includes(DYN)) {
      nameOnly(v.slice(v.lastIndexOf(DYN) + 1));
      continue;
    }
    if (/^~\+(?:\/|$)/.test(v) && cwd !== void 0) {
      result.push({ type: "path", path: resolve(cwd, `.${v.slice(2)}`) });
      continue;
    }
    if (/^~[^/]/.test(v)) {
      out.dynamic.push(v.split("/")[0]);
      out.unknownCwd = true;
      const slash = v.indexOf("/");
      if (slash !== -1) nameOnly(v.slice(slash));
      continue;
    }
    const expanded = expandHome(v);
    if (!isAbsolute(expanded) && cwd === void 0) {
      out.unknownCwd = true;
      nameOnly(expanded);
      continue;
    }
    const abs = resolve(cwd ?? "/", expanded);
    if (w.glob && /[*?[]/.test(v)) {
      const g = expandGlob(abs);
      if (g.overflow) result.push({ type: "search", path: globStaticDir(abs) });
      else for (const m of g.matches) result.push({ type: "path", path: m });
    } else result.push({ type: "path", path: abs });
  }
  return result;
}
function parseArgs(words, start, spec = {}) {
  const valued = new Set(spec.valued ?? []);
  const res = { pos: [], dashAt: -1, flags: [], values: [], next: words.length };
  let j = start;
  for (; j < words.length; j++) {
    const w = words[j];
    const t = w.text;
    if (res.dashAt === -1 && t === "--") {
      res.dashAt = res.pos.length;
      if (spec.stopAtPositional) {
        res.next = j + 1;
        return res;
      }
      continue;
    }
    if (res.dashAt !== -1 || !t.startsWith("-") || t === "-") {
      if (spec.stopAtPositional) {
        res.next = j;
        return res;
      }
      res.pos.push(w);
      continue;
    }
    res.flags.push(t);
    if (valued.has(t) && !/^-[A-Za-z]$/.test(t)) {
      if (j + 1 < words.length) res.values.push({ flag: t, word: { ...words[++j], flagValue: true } });
      continue;
    }
    if (t.startsWith("--")) {
      const eq = t.indexOf("=");
      const name = eq === -1 ? t : t.slice(0, eq);
      if (eq !== -1) res.values.push({ flag: name, word: { ...w, text: t.slice(eq + 1), flagValue: true } });
      else if (valued.has(name) && j + 1 < words.length) res.values.push({ flag: name, word: { ...words[++j], flagValue: true } });
      continue;
    }
    for (let k = 1; k < t.length; k++) {
      const flag = `-${t[k]}`;
      if (!valued.has(flag)) continue;
      const rest = t.slice(k + 1);
      if (rest !== "") res.values.push({ flag, word: { ...w, text: rest, flagValue: true } });
      else if (j + 1 < words.length) res.values.push({ flag, word: { ...words[++j], flagValue: true } });
      break;
    }
  }
  res.next = j;
  return res;
}
function unwrap(words) {
  let k = 0;
  let cwdWord;
  for (; ; ) {
    while (k < words.length && (ASSIGNMENT.test(words[k].text) || KEYWORDS.has(words[k].text))) k++;
    if (k >= words.length) return { index: k, cwdWord };
    const name = basename(words[k].text);
    const spec = WRAPPERS[name];
    if (!spec) return { index: k, cwdWord };
    const p = parseArgs(words, k + 1, { ...spec, stopAtPositional: true });
    k = p.next;
    if (name === "env") {
      while (k < words.length && ASSIGNMENT.test(words[k].text)) k++;
      cwdWord = optionValues(p, "-C", "--chdir")[0] ?? cwdWord;
      const split = optionValues(p, "-S", "--split-string")[0];
      if (split) return { index: words.length, cwdWord, script: [split.text, ...words.slice(k).map((w) => quoteArg(w.text))].join(" ") };
    }
    if (name === "watch" && !p.flags.some((f) => f === "-x" || f === "--exec")) {
      return {
        index: words.length,
        cwdWord,
        script: words.slice(k).map((w) => w.text).join(" ")
      };
    }
    if (name === "chrt" && p.flags.some((f) => /^-[a-z]*p/.test(f) || f === "--pid")) return { index: words.length, cwdWord };
    k += spec.positional ?? 0;
    if (name === "flock") {
      const inline = optionValues(p, "-c", "--command")[0] ?? (/^(?:-c|--command)$/.test(words[k]?.text ?? "") ? words[k + 1] : void 0);
      if (inline) return { index: words.length, cwdWord, script: inline.text };
    }
  }
}
function isGitContentCommand(command) {
  return command.startsWith("git ") && GIT_CONTENT.has(command.slice(4));
}
function analyzeShell(command, opts) {
  const out = { refs: [], commands: [], dynamic: [], unknownCwd: false };
  if (Array.isArray(command)) {
    const [bin, flag, script] = command;
    if (command.length === 3 && typeof bin === "string" && INTERPRETERS.test(basename(bin)) && /^-[a-z]*c$/.test(String(flag)) && typeof script === "string") {
      return analyzeShell(script, opts);
    }
    return analyzeShell(command.map(quoteArg).join(" "), opts);
  }
  analyzeInto(command, [opts.cwd], { out, aliases: /* @__PURE__ */ new Map() }, 0);
  out.dynamic = [...new Set(out.dynamic)];
  const seen = /* @__PURE__ */ new Set();
  out.refs = out.refs.filter((r) => {
    const key = JSON.stringify([r.kind, r.path, r.command, r.raw, r.explicit, r.redirect, r.fromOption, r.aliasTo, r.walk !== void 0]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return out;
}
function quoteArg(a) {
  return `'${String(a).replaceAll("'", `'\\''`)}'`;
}
function analyzeInto(command, cwds, ctx, depth, positional) {
  if (depth > 8) {
    ctx.out.dynamic.push("nested substitution");
    return;
  }
  const st = tokenize(command, { cwd: cwds.length === 1 ? cwds[0] : void 0, positional });
  ctx.out.dynamic.push(...st.dynamic);
  let cur = cwds;
  const stack = [];
  let prevOp;
  const nodes = st.structure;
  for (let n = 0; n < nodes.length; n++) {
    const node = nodes[n];
    if (node.type === "open") {
      stack.push(cur);
      prevOp = void 0;
      continue;
    }
    if (node.type === "close") {
      cur = stack.pop() ?? cur;
      continue;
    }
    if (node.type === "op") {
      prevOp = node.op;
      continue;
    }
    for (const s of st.substitutions) if (s.at === node.index) analyzeInto(s.text, cur, ctx, depth + 1);
    const after = nodes[n + 1];
    const nextOp = after?.type === "op" ? after.op : void 0;
    const moved = analyzeCommand(st.commands[node.index], cur, ctx, depth);
    if (moved && prevOp !== "|" && nextOp !== "|" && nextOp !== "&") {
      const certain = nextOp === "&&" || (nextOp === ";" || nextOp === "\n" || nextOp === void 0) && moved.exists;
      cur = certain ? moved.cwds : uniqueCwds([...cur, ...moved.cwds]);
    }
    prevOp = void 0;
  }
  for (const s of st.substitutions) if (st.commands[s.at] === void 0) analyzeInto(s.text, cur, ctx, depth + 1);
}
function explicitPath(text) {
  return text.startsWith("/") || text.startsWith("~") || text.startsWith("./") || text.startsWith("../") || text === "." || text === "..";
}
function cwdsAfter(word, cwds, out) {
  if (!word) return cwds;
  return uniqueCwds(
    cwds.flatMap((cwd) => {
      const [only, ...more] = resolveWord(word, cwd, out);
      return only?.type === "path" && more.length === 0 ? [only.path] : [void 0];
    })
  );
}
function analyzeCommand(sc, cwds, ctx, depth) {
  const out = ctx.out;
  const unwrapped = unwrap(sc.words);
  const k = unwrapped.index;
  const cmd = k < sc.words.length ? basename(sc.words[k].text) : "";
  if (sc.words.length > 0) out.commands.push(sc.words.map((w) => w.text));
  const pushFrom = (from) => (w, kind, opts = {}) => {
    const command = opts.command ?? cmd;
    if (/(?:^|\/)\.\.\.$/.test(w.text)) {
      w = { ...w, text: w.text.replace(/\/?\.\.\.$/, "") || "." };
      kind = "list";
    }
    const extra = {
      ...opts.redirect ? { redirect: true } : {},
      ...opts.fromOption || w.flagValue ? { fromOption: true } : {},
      ...opts.walk ? { walk: opts.walk } : {}
    };
    for (const cwd of from) {
      for (const r of resolveWord(w, cwd, out)) {
        if (r.type === "name") {
          out.refs.push({ path: r.name, kind, raw: w.text, command, explicit: false, ...extra });
          continue;
        }
        if (r.type === "search") {
          out.refs.push({ path: r.path, kind: "search", raw: w.text, command, explicit: true, ...extra });
          continue;
        }
        const explicit = opts.force || explicitPath(w.text) || w.glob || exists(r.path);
        const aliasTo = opts.aliasTo?.(r.path);
        out.refs.push({ path: r.path, kind, raw: w.text, command, explicit, ...extra, ...aliasTo ? { aliasTo } : {} });
        if (kind !== "write") {
          for (const [dest, sources] of ctx.aliases)
            if (r.path === dest || r.path.startsWith(`${dest}/`))
              for (const src of sources) out.refs.push({ path: src + r.path.slice(dest.length), kind, raw: w.text, command, explicit: true, ...extra });
        }
      }
    }
  };
  const push = pushFrom(cwds);
  for (const r of sc.redirects) {
    if (r.op === "<<" || r.op === "<<-" || r.op === "<<<") continue;
    const target = r.target.text;
    if (target.includes(DYN)) out.dynamic.push("redirection to a computed path");
    if (/^\/dev\/(?:null|stdout|stderr|stdin|tty|zero|u?random|fd\/\d+)$/.test(target)) continue;
    push(r.target, r.op.includes("<") ? "read" : "write", { force: true, redirect: true });
  }
  const here = cwdsAfter(unwrapped.cwdWord, cwds, out);
  if (unwrapped.script !== void 0) {
    analyzeInto(unwrapped.script, here, ctx, depth + 1);
    return void 0;
  }
  if (k >= sc.words.length) return void 0;
  if (here !== cwds) {
    analyzeCommand({ ...sc, words: sc.words.slice(k), redirects: [] }, here, ctx, depth);
    return void 0;
  }
  if (cmd === "cd" || cmd === "pushd") {
    const args = parseArgs(sc.words, k + 1, { valued: [] }).pos;
    const target = args[0];
    if (target === void 0 && cmd === "cd") return { cwds: [homedir()], exists: true };
    if (target === void 0 || target.text === "-" || target.text.includes(DYN)) {
      out.dynamic.push(`${cmd} to a computed directory`);
      return { cwds: [void 0], exists: false };
    }
    const next = cwds.map((cwd) => {
      const [only, ...more] = resolveWord(target, cwd, out);
      return only?.type === "path" && more.length === 0 ? only.path : void 0;
    });
    for (const dir of next) if (dir) out.refs.push({ path: dir, kind: "list", raw: target.text, command: cmd, explicit: true });
    return { cwds: uniqueCwds(next), exists: next.every((d) => d !== void 0 && isDirectory(d)) };
  }
  if (cmd === "popd") {
    out.dynamic.push("popd");
    return { cwds: [void 0], exists: false };
  }
  if (EVAL_COMMANDS.has(cmd)) out.dynamic.push(cmd);
  if (cmd === "eval") {
    const text = sc.words.slice(k + 1).map((w) => w.text);
    if (!text.some((t) => t.includes(DYN))) analyzeInto(text.join(" "), cwds, ctx, depth + 1);
    return void 0;
  }
  if (SHELLS.test(cmd)) return analyzeShellCommand(sc, k, cmd, cwds, ctx, depth, push);
  if (INTERPRETERS.test(cmd)) {
    analyzeInterpreter(sc, k, cmd, push, out);
    return void 0;
  }
  if (NON_PATH_ARGS.has(cmd)) return void 0;
  if (cmd === "git") {
    analyzeGit(sc.words, k, cwds, ctx);
    return void 0;
  }
  const spec = COMMAND_SPECS[cmd] ?? {};
  const parsed = parseArgs(sc.words, k + 1, spec);
  const { pos, flags } = parsed;
  const known = new Set(spec.valued ?? []);
  const paths = new Set(spec.paths ?? []);
  const namesOnly = LIST_ARGS.has(cmd) || WRITE_ARGS.has(cmd);
  for (const { flag, word } of parsed.values) if (paths.has(flag) || !known.has(flag) && !namesOnly) push(word, "read", { fromOption: true });
  if (cmd === "xargs") {
    return void 0;
  }
  if (cmd === "find") {
    analyzeFind(sc.words, k, cwds, ctx, depth, push);
    return void 0;
  }
  const searcher = /^(?:grep|egrep|fgrep|rg|ag|ack)$/.test(cmd);
  const patternGiven = parsed.values.some((v) => /^(?:-e|--regexp|-f|--file)$/.test(v.flag)) || cmd === "rg" && flags.includes("--files");
  const targets = searcher && !patternGiven ? pos.slice(1) : pos;
  const recursive = cmd === "rg" || cmd === "ag" || cmd === "ack" || cmd === "fd" || cmd === "fdfind" || cmd === "tree" || cmd === "du" || (cmd === "grep" || cmd === "egrep" || cmd === "fgrep") && hasFlag(flags, ["r", "R"], ["--recursive", "--dereference-recursive"]) || cmd === "ls" && hasFlag(flags, ["R"], ["--recursive"]) || (cmd === "zip" || cmd === "rsync" || cmd === "scp" || cmd === "cp") && hasFlag(flags, ["r", "R", "a"], ["--recursive", "--archive"]) || cmd === "tar" && (hasFlag(flags, ["c"], ["--create"]) || /^c/.test(pos[0]?.text ?? ""));
  if (recursive) {
    const walk = contentWalk(cmd, flags, parsed);
    const from = cmd === "tar" ? cwdsAfter(optionValues(parsed, "-C", "--directory")[0], cwds, out) : cwds;
    const pushHere = from === cwds ? push : pushFrom(from);
    if (targets.length === 0) {
      for (const cwd of from) {
        if (cwd !== void 0) out.refs.push({ path: cwd, kind: "search", raw: ".", command: cmd, explicit: true, ...walk ? { walk } : {} });
        else out.unknownCwd = true;
      }
    }
    for (const w of targets) pushHere(w, "search", { force: cmd !== "tar" && cmd !== "zip", walk });
    return void 0;
  }
  if (LIST_ARGS.has(cmd)) {
    if (cmd === "ls" && targets.length === 0) {
      for (const cwd of cwds) {
        if (cwd !== void 0) out.refs.push({ path: cwd, kind: "list", raw: ".", command: cmd, explicit: true });
        else out.unknownCwd = true;
      }
    }
    for (const w of targets) push(w, "list");
    return void 0;
  }
  if (WRITE_ARGS.has(cmd)) {
    for (const w of targets) push(w, "write");
    return void 0;
  }
  if (cmd === "cp" || cmd === "mv" || cmd === "ln" || cmd === "install") {
    analyzeAlias(cmd, targets, flags, cwds, ctx, push, optionValues(parsed, "-t", "--target-directory")[0]);
    return void 0;
  }
  if (cmd === "sed") {
    const inPlace = flags.some((f) => /^-[a-zA-Z]*[iI]/.test(f) || f.startsWith("--in-place"));
    const scriptGiven = parsed.values.some((v) => /^(?:-e|--expression|-f|--file)$/.test(v.flag));
    for (const w of scriptGiven ? targets : targets.slice(1)) push(w, inPlace ? "write" : "read");
    return void 0;
  }
  if (cmd === "dd") {
    for (const w of sc.words) {
      const m = /^(if|of)=(.+)$/.exec(w.text);
      if (m) push({ ...w, text: m[2] }, m[1] === "if" ? "read" : "write", { force: true });
    }
    return void 0;
  }
  if (cmd === "awk" || cmd === "gawk") {
    const inPlace = sc.words.some((w) => w.text.includes("inplace"));
    const programFile = parsed.values.some((v) => v.flag === "-f" || v.flag === "--file");
    for (const w of programFile ? targets : targets.slice(1)) if (!/^inplace(?:\.awk)?$/.test(w.text)) push(w, inPlace ? "write" : "read");
    return void 0;
  }
  if (/^(?:curl|wget|http|https|xh)$/.test(cmd)) {
    for (const w of sc.words) {
      const m = /(?:^|=)@(.+)$/.exec(w.text);
      if (m && !m[1].includes(DYN)) push({ ...w, text: m[1] }, "read", { force: true });
    }
  }
  for (const w of targets) push(w, "read");
  return void 0;
}
function contentWalk(cmd, flags, parsed) {
  const base = { hidden: true, ignore: false, include: [], exclude: [], excludeDir: [] };
  const texts = (...f) => optionValues(parsed, ...f).map((w) => w.text);
  if (cmd === "grep" || cmd === "egrep" || cmd === "fgrep") {
    if (hasFlag(flags, ["l", "L", "c", "q"], ["--files-with-matches", "--files-without-match", "--count", "--quiet", "--silent"])) return void 0;
    return { ...base, include: texts("--include"), exclude: texts("--exclude"), excludeDir: texts("--exclude-dir") };
  }
  if (cmd === "rg") {
    if (hasFlag(flags, ["l", "c", "q"], ["--files", "--files-with-matches", "--files-without-match", "--count", "--count-matches", "--quiet"]))
      return void 0;
    const u = flags.reduce((n, f) => n + (/^-[A-Za-z]*u/.test(f) ? (f.match(/u/g) ?? []).length : 0), 0);
    const globs = texts("-g", "--glob", "--iglob");
    return {
      ...base,
      hidden: u >= 2 || flags.includes("--hidden") || flags.includes("-."),
      ignore: u === 0 && !flags.includes("--no-ignore"),
      include: globs.filter((g) => !g.startsWith("!")),
      exclude: globs.filter((g) => g.startsWith("!")).map((g) => g.slice(1))
    };
  }
  if (cmd === "ag" || cmd === "ack") {
    if (hasFlag(flags, ["l", "L", "c", "g", "f"], ["--files-with-matches", "--files-without-matches", "--count"])) return void 0;
    const unrestricted = hasFlag(flags, ["u"], ["--unrestricted"]);
    return { ...base, hidden: unrestricted || flags.includes("--hidden"), ignore: !unrestricted && !hasFlag(flags, ["U"], ["--skip-vcs-ignores"]) };
  }
  if (cmd === "tar") return { ...base, exclude: texts("--exclude") };
  if (cmd === "zip") return base;
  return void 0;
}
function analyzeFind(words, k, cwds, ctx, depth, push) {
  const out = ctx.out;
  let j = k + 1;
  while (j < words.length && /^-[HLP]$/.test(words[j].text)) j++;
  const roots = [];
  for (; j < words.length; j++) {
    const t = words[j].text;
    if (t.startsWith("-") || t === "(" || t === "!") break;
    roots.push(words[j]);
  }
  const names = [];
  let complex = false;
  let readsContent = false;
  const moves = [];
  for (; j < words.length; j++) {
    const t = words[j].text;
    if (t === "-name" || t === "-iname") names.push(words[++j]?.text ?? "");
    else if (t === "-o" || t === "-or" || t === "!" || t === "-not") complex = true;
    else if (t === "-exec" || t === "-execdir" || t === "-ok" || t === "-okdir") {
      out.dynamic.push("find -exec");
      const start = j + 1;
      while (j + 1 < words.length && words[j + 1].text !== ";" && words[j + 1].text !== "+") j++;
      const argv = words.slice(start, j + 1).filter((w) => !w.text.includes("{}"));
      j++;
      if (argv.length === 0) continue;
      const exec = basename(argv[0].text);
      if (/^(?:cat|head|tail|less|more|bat|grep|egrep|fgrep|rg|strings|xxd|od|hexdump|base64|nl|tac|sed|awk|gawk|cp|tar|zip|curl|jq|ditto|install|rsync|scp|dd)$/.test(
        exec
      ))
        readsContent = true;
      else if (exec === "mv" || exec === "ln") {
        const all = words.slice(start, j);
        const parsed = parseArgs(all, 1, COMMAND_SPECS[exec]);
        const dest = optionValues(parsed, "-t", "--target-directory")[0] ?? parsed.pos[parsed.pos.length - 1];
        const into = optionValues(parsed, "-t", "--target-directory").length > 0;
        if (dest !== void 0 && dest.text !== "{}") {
          const perFileDir = t === "-execdir" || t === "-okdir";
          const text = into && !dest.text.endsWith("/") ? `${dest.text}/` : dest.text;
          const base = cwds.find((c) => c !== void 0);
          if (perFileDir || text.startsWith("{}")) moves.push({ dest: text, perFileDir });
          else if (base !== void 0) moves.push({ dest: resolve(base, expandHome(text)) + (text.endsWith("/") ? "/" : ""), perFileDir });
          else readsContent = true;
        }
      }
      analyzeCommand({ words: argv, redirects: [], stdinLiteral: false }, cwds, ctx, depth + 1);
    }
  }
  const aliasTo = !readsContent && moves.length === 1 ? moves[0] : void 0;
  const walk = readsContent || moves.length > 0 ? { hidden: true, ignore: false, include: complex ? [] : names, exclude: [], excludeDir: [], ...aliasTo ? { aliasTo } : {} } : void 0;
  if (roots.length === 0) {
    for (const cwd of cwds) {
      if (cwd !== void 0) out.refs.push({ path: cwd, kind: "search", raw: ".", command: "find", explicit: true, ...walk ? { walk } : {} });
      else out.unknownCwd = true;
    }
  }
  for (const w of roots) push(w, "search", { force: true, walk });
}
function analyzeAlias(cmd, targets, flags, cwds, ctx, push, into) {
  if (into === void 0 && targets.length < 2) {
    for (const w of targets) push(w, "read");
    return;
  }
  const destWord = into ?? targets[targets.length - 1];
  const sources = into ? targets : targets.slice(0, -1);
  const symbolic = cmd === "ln" && hasFlag(flags, ["s"], ["--symbolic"]);
  for (const cwd of cwds) {
    const dest = resolveWord(destWord, cwd, ctx.out).find((r) => r.type === "path")?.path;
    const intoDir = dest !== void 0 && (into !== void 0 || sources.length > 1 || destWord.text.endsWith("/") || isDirectory(dest));
    for (const w of sources) {
      const base = symbolic && dest !== void 0 && !isAbsolute(expandHome(w.text)) ? intoDir ? dest : dirname(dest) : cwd;
      for (const r of resolveWord(w, base, ctx.out)) {
        if (r.type !== "path") {
          const path = r.type === "name" ? r.name : r.path;
          ctx.out.refs.push({ path, kind: r.type === "search" ? "search" : "read", raw: w.text, command: cmd, explicit: r.type === "search" });
          continue;
        }
        const name = dest === void 0 ? void 0 : intoDir ? join(dest, basename(r.path)) : dest;
        const explicit = explicitPath(w.text) || w.glob || exists(r.path);
        ctx.out.refs.push({ path: r.path, kind: "read", raw: w.text, command: cmd, explicit, ...name ? { aliasTo: name } : {} });
        if (explicit && name) ctx.aliases.set(name, [...ctx.aliases.get(name) ?? [], r.path]);
      }
    }
  }
  push(destWord, "write");
}
function analyzeShellCommand(sc, k, cmd, cwds, ctx, depth, push) {
  const parsed = parseArgs(sc.words, k + 1, { valued: ["-o", "+o", "-O", "+O", "--rcfile", "--init-file"], stopAtPositional: true });
  const inline = parsed.flags.some((f) => /^-[A-Za-z]*c[A-Za-z]*$/.test(f));
  const rest = sc.words.slice(parsed.next);
  if (inline) {
    const script = rest[0];
    if (!script || script.text.includes(DYN)) {
      ctx.out.dynamic.push(`${cmd} -c`);
      return void 0;
    }
    analyzeInto(
      script.text,
      cwds,
      ctx,
      depth + 1,
      rest.slice(1).map((w) => w.text)
    );
    return void 0;
  }
  if (rest.length === 0) {
    if (sc.stdinText !== void 0 && !sc.stdinText.includes(DYN)) analyzeInto(sc.stdinText, cwds, ctx, depth + 1);
    else ctx.out.dynamic.push(`${cmd} reading a program from stdin`);
    return void 0;
  }
  push(rest[0], "exec");
  for (const w of rest.slice(1)) push(w, "read");
  return void 0;
}
function analyzeInterpreter(sc, k, cmd, push, out) {
  const spec = INTERPRETER_SPECS.find((s) => s.re.test(cmd)) ?? { inline: [], valued: [] };
  let module = false;
  const inlineShort = spec.inline.filter((f) => /^-[A-Za-z]$/.test(f));
  const pos = [];
  let inline;
  let edits = false;
  for (let j = k + 1; j < sc.words.length; j++) {
    const w = sc.words[j];
    const t = w.text;
    if (pos.length > 0 && inline === void 0 && !module) {
      pos.push(w);
      continue;
    }
    if (spec.inline.includes(t)) {
      inline = t;
      j++;
      continue;
    }
    if (spec.module !== void 0 && (t === spec.module || t.startsWith(spec.module))) {
      module = true;
      if (t === spec.module) j++;
      for (const w2 of sc.words.slice(j + 1)) push(w2, "read");
      return;
    }
    if (t.startsWith("--")) {
      const eq = t.indexOf("=");
      const name = eq === -1 ? t : t.slice(0, eq);
      if (eq !== -1) push({ ...w, text: t.slice(eq + 1), flagValue: true }, "read", { fromOption: true });
      else if (spec.valued.includes(name) && j + 1 < sc.words.length) push(sc.words[++j], "read", { fromOption: true });
      continue;
    }
    if (t.startsWith("-") && t.length > 1) {
      if (/^-[A-Za-z]*i/.test(t) && /^(?:perl|ruby)$/.test(cmd)) edits = true;
      for (let c = 1; c < t.length; c++) {
        const flag = `-${t[c]}`;
        if (inlineShort.includes(flag)) {
          inline = flag;
          if (c + 1 >= t.length) j++;
          break;
        }
        if (spec.valued.includes(flag)) {
          if (c + 1 >= t.length && j + 1 < sc.words.length) push(sc.words[++j], "read", { fromOption: true });
          break;
        }
      }
      continue;
    }
    pos.push(w);
  }
  if (inline !== void 0) {
    out.dynamic.push(`${cmd} ${inline}`);
    for (const w of pos) push(w, edits ? "write" : "read");
    return;
  }
  if (pos.length === 0) {
    out.dynamic.push(`${cmd} reading a program from stdin`);
    return;
  }
  push(pos[0], "exec");
  for (const w of pos.slice(1)) push(w, "read");
}
function analyzeGit(words, k, cwds, ctx) {
  const out = ctx.out;
  let j = k + 1;
  let here = cwds;
  let workTree;
  for (; j < words.length; j++) {
    const t = words[j].text;
    if (!t.startsWith("-")) break;
    const eq = t.indexOf("=");
    const name = eq === -1 ? t : t.slice(0, eq);
    const value = eq !== -1 ? { ...words[j], text: t.slice(eq + 1) } : GIT_GLOBAL_VALUED.has(name) && name !== "--exec-path" ? words[++j] : void 0;
    if (name === "-C") here = cwdsAfter(value, here, out);
    if (name === "--work-tree") workTree = value;
  }
  const sub = words[j]?.text ?? "";
  const command = `git ${sub}`;
  const parsed = parseArgs(words, j + 1, {
    valued: ["-n", "--max-count", "--author", "--committer", "--grep", "--since", "--until", "--format", "--pretty", "-m", "-e", "-S", "-G"]
  });
  const { pos, dashAt, flags } = parsed;
  const push = (w, kind, from, force = false) => {
    for (const cwd of from)
      for (const r of resolveWord(w, cwd, out)) {
        if (r.type === "name") out.refs.push({ path: r.name, kind, raw: w.text, command, explicit: false });
        else out.refs.push({ path: r.path, kind, raw: w.text, command, explicit: force || explicitPath(w.text) || exists(r.path) });
      }
  };
  const gitDirOnly = !workTree && words.slice(k + 1, j).some((w) => w.text.startsWith("--git-dir"));
  const roots = workTree ? cwdsAfter(workTree, here, out) : uniqueCwds(here.map((cwd) => cwd === void 0 || gitDirOnly ? cwd : repositoryRoot(cwd) ?? cwd));
  for (const w of pos) {
    const m = /^[^:\s]*:(.+)$/.exec(w.text);
    if (!m || w.text.includes("://") || sub !== "show" && sub !== "cat-file") continue;
    const relToCwd = /^\.\.?\//.test(m[1]);
    push({ ...w, text: m[1] }, "read", relToCwd ? here : roots, true);
  }
  if (sub === "mv") {
    analyzeAlias("mv", pos, flags, here, ctx, (w, kind) => push(w, kind, here));
    return;
  }
  if (!GIT_CONTENT.has(sub)) {
    for (const w of pos) push(w, "list", here);
    return;
  }
  const patch = flags.some((f) => GIT_PATCH.test(f));
  const namesOnly = !patch && flags.some((f) => GIT_NAMES_ONLY.includes(f.split("=")[0]));
  const logWithoutPatch = (sub === "log" || sub === "whatchanged" || sub === "reflog") && !patch;
  const stashWithoutPatch = sub === "stash" && !(pos[0]?.text === "show" && flags.some((f) => f === "-p" || f === "--patch"));
  if (namesOnly && sub !== "grep" || logWithoutPatch || stashWithoutPatch) {
    for (const w of pos) push(w, "list", here);
    return;
  }
  const candidates = dashAt !== -1 ? pos.slice(dashAt) : (sub === "grep" ? pos.slice(1) : pos).filter((w) => here.some((cwd) => exists(resolve(cwd ?? "/", expandHome(w.text)))));
  const pathspecs = candidates.filter((w) => !w.text.includes(DYN));
  if (pathspecs.length === 0) {
    for (const root of roots) {
      if (root === void 0) out.unknownCwd = true;
      else out.refs.push({ path: root, kind: "search", raw: ".", command, explicit: true });
    }
    return;
  }
  for (const w of pathspecs) push(w, "search", here, true);
}
function secretgateInvocation(argv) {
  const words = argv.map((text) => ({ text, glob: false, brace: false }));
  const { index, script } = unwrap(words);
  if (script !== void 0) return analyzeShell(script, { cwd: "/" }).commands.map(secretgateInvocation).find(Boolean);
  const skipFlags = (j2) => {
    while (j2 < argv.length && argv[j2].startsWith("-")) j2++;
    return j2;
  };
  const sub = (j2) => {
    const k = skipFlags(j2);
    const verb = argv[k];
    if (verb === void 0) return void 0;
    const next = argv[skipFlags(k + 1)];
    return (verb === "vault" || verb === "verifier") && next ? `${verb} ${next}` : verb;
  };
  const first = argv[index];
  if (first === void 0) return void 0;
  const name = basename(first);
  if (first.includes(DYN)) {
    const verb = sub(index + 1);
    return verb ? `?${verb}` : void 0;
  }
  const isSelf = (w) => w !== void 0 && (/^secretgate(?:@.*)?$/.test(w) || basename(w) === "secretgate.mjs");
  if (name === "secretgate" || name === "secretgate.mjs") return sub(index + 1);
  if (JS_RUNTIMES.test(name)) {
    const j2 = skipFlags(index + 1);
    if (argv[j2] !== void 0 && basename(argv[j2]) === "secretgate.mjs") return sub(j2 + 1);
  }
  if (!PACKAGE_MANAGERS.test(name)) return void 0;
  let j = index + 1;
  let call;
  const skipOptions = () => {
    while (j < argv.length && argv[j].startsWith("-") && argv[j] !== "--") {
      const t = argv[j];
      const eq = t.indexOf("=");
      const flag = eq === -1 ? t : t.slice(0, eq);
      if (flag === "-c" || flag === "--call") call = eq === -1 ? argv[j + 1] : t.slice(eq + 1);
      if (eq === -1 && RUNNER_VALUED.has(flag)) j++;
      j++;
    }
  };
  skipOptions();
  if (!/^(?:npx|pnpx|bunx)$/.test(name) && /^(?:exec|dlx|x|run|run-script)$/.test(argv[j] ?? "")) {
    j++;
    skipOptions();
  }
  if (argv[j] === "--") j++;
  if (call !== void 0) return analyzeShell(call, { cwd: "/" }).commands.map(secretgateInvocation).find(Boolean);
  return isSelf(argv[j]) ? sub(j + 1) : void 0;
}
var DYN, SEP_CHARS, ANSI_ESCAPES, VAR_RE, BRACE_LIMIT, GLOB_LIMIT, optionValues, hasFlag, COMMAND_SPECS, WRAPPERS, KEYWORDS, ASSIGNMENT, NON_PATH_ARGS, WRITE_ARGS, LIST_ARGS, INTERPRETERS, SHELLS, EVAL_COMMANDS, INTERPRETER_SPECS, GIT_CONTENT, uniqueCwds, GIT_NAMES_ONLY, GIT_PATCH, GIT_GLOBAL_VALUED, JS_RUNTIMES, PACKAGE_MANAGERS, RUNNER_VALUED;
var init_shell_paths = __esm({
  "src/shell-paths.ts"() {
    "use strict";
    init_allowlist();
    init_paths();
    init_paths();
    DYN = "\0";
    SEP_CHARS = /* @__PURE__ */ new Set([";", "&", "|", "(", ")", "\n"]);
    ANSI_ESCAPES = {
      n: "\n",
      t: "	",
      r: "\r",
      a: "\x07",
      b: "\b",
      e: "\x1B",
      E: "\x1B",
      f: "\f",
      v: "\v",
      "\\": "\\",
      "'": "'",
      '"': '"',
      "?": "?"
    };
    VAR_RE = /^[A-Za-z_][A-Za-z0-9_]*/;
    BRACE_LIMIT = 256;
    GLOB_LIMIT = 2e3;
    optionValues = (p, ...flags) => p.values.filter((v) => flags.includes(v.flag)).map((v) => v.word);
    hasFlag = (flags, short, long) => flags.some((f) => long.includes(f.split("=")[0]) || /^-[A-Za-z]+$/.test(f) && short.some((s) => f.includes(s)));
    COMMAND_SPECS = {
      grep: {
        valued: [
          "-e",
          "--regexp",
          "-f",
          "--file",
          "-m",
          "--max-count",
          "-A",
          "-B",
          "-C",
          "--after-context",
          "--before-context",
          "--include",
          "--exclude",
          "--exclude-dir",
          "--exclude-from",
          "--label",
          "--binary-files",
          "-d",
          "--directories",
          "-D",
          "--devices",
          "--group-separator"
        ],
        paths: ["-f", "--file", "--exclude-from"]
      },
      rg: {
        valued: [
          "-e",
          "--regexp",
          "-f",
          "--file",
          "-g",
          "--glob",
          "--iglob",
          "-t",
          "--type",
          "-T",
          "--type-not",
          "--type-add",
          "--type-clear",
          "-m",
          "--max-count",
          "-A",
          "-B",
          "-C",
          "--after-context",
          "--before-context",
          "--context",
          "-M",
          "--max-columns",
          "--max-depth",
          "-d",
          "--max-filesize",
          "-j",
          "--threads",
          "-E",
          "--encoding",
          "--sort",
          "--sortr",
          "-r",
          "--replace",
          "--pre",
          "--pre-glob",
          "--color",
          "--colors",
          "--context-separator",
          "--path-separator",
          "--engine",
          "--ignore-file"
        ],
        paths: ["-f", "--file", "--ignore-file"]
      },
      ag: {
        valued: [
          "-G",
          "--file-search-regex",
          "-g",
          "--ignore",
          "--ignore-dir",
          "-A",
          "-B",
          "-C",
          "-m",
          "--max-count",
          "--depth",
          "-p",
          "--path-to-ignore",
          "-W",
          "--width"
        ],
        paths: ["-p", "--path-to-ignore"]
      },
      ack: { valued: ["--type", "--match", "--ignore-dir", "--ignore-file", "-A", "-B", "-C", "-m", "--max-count"] },
      head: { valued: ["-n", "-c", "--lines", "--bytes"] },
      tail: { valued: ["-n", "-c", "--lines", "--bytes", "-s", "--sleep-interval", "--pid"] },
      sed: { valued: ["-e", "--expression", "-f", "--file"], paths: ["-f", "--file"] },
      awk: {
        valued: ["-f", "--file", "-v", "--assign", "-F", "--field-separator", "-i", "--include", "-l", "--load", "-E", "--exec"],
        paths: ["-f", "--file", "-E", "--exec"]
      },
      xargs: {
        valued: [
          "-a",
          "--arg-file",
          "-n",
          "--max-args",
          "-L",
          "--max-lines",
          "-s",
          "--max-chars",
          "-P",
          "--max-procs",
          "-d",
          "--delimiter",
          "-E",
          "--eof",
          "-I",
          "--replace",
          "--process-slot-var"
        ],
        paths: ["-a", "--arg-file"],
        stopAtPositional: true
      },
      tar: {
        valued: [
          "-f",
          "--file",
          "-C",
          "--directory",
          "-T",
          "--files-from",
          "-X",
          "--exclude-from",
          "--exclude",
          "-b",
          "--blocking-factor",
          "-H",
          "--format",
          "--transform",
          "-I",
          "--use-compress-program",
          "--owner",
          "--group",
          "--mode",
          "--mtime"
        ],
        paths: ["-T", "--files-from"]
      },
      zip: { valued: ["-P", "--password", "-b", "-n", "-t", "-tt", "-O", "-Z"] },
      openssl: { valued: ["-out", "-keyout", "-passout", "-passin", "-subj", "-days"] },
      curl: {
        valued: [
          "-H",
          "--header",
          "-X",
          "--request",
          "-A",
          "--user-agent",
          "-e",
          "--referer",
          "-w",
          "--write-out",
          "-m",
          "--max-time",
          "--connect-timeout",
          "-x",
          "--proxy",
          "-u",
          "--user"
        ]
      },
      find: {}
    };
    for (const cmd of ["cp", "mv", "ln", "install"]) COMMAND_SPECS[cmd] = { valued: ["-t", "--target-directory"] };
    COMMAND_SPECS.egrep = COMMAND_SPECS.grep;
    COMMAND_SPECS.fgrep = COMMAND_SPECS.grep;
    COMMAND_SPECS.gawk = COMMAND_SPECS.awk;
    WRAPPERS = {
      sudo: {
        valued: [
          "-u",
          "--user",
          "-g",
          "--group",
          "-h",
          "--host",
          "-p",
          "--prompt",
          "-C",
          "--close-from",
          "-D",
          "--chdir",
          "-r",
          "--role",
          "-t",
          "--type",
          "-U",
          "--other-user",
          "-T",
          "--command-timeout"
        ]
      },
      doas: { valued: ["-u", "-C"] },
      env: { valued: ["-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"] },
      nice: { valued: ["-n", "--adjustment"] },
      timeout: { valued: ["-k", "--kill-after", "-s", "--signal"], positional: 1 },
      flock: { valued: ["-w", "--wait", "--timeout", "-E", "--conflict-exit-code", "-c", "--command"], positional: 1 },
      watch: { valued: ["-n", "--interval", "-q", "--equexit"] },
      chrt: { positional: 1 },
      ionice: { valued: ["-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"] },
      stdbuf: { valued: ["-i", "--input", "-o", "--output", "-e", "--error"] },
      time: { valued: ["-f", "--format", "-o", "--output"] },
      nohup: {},
      command: {},
      builtin: {},
      exec: { valued: ["-a"] },
      caffeinate: { valued: ["-t", "-w"] }
    };
    KEYWORDS = /* @__PURE__ */ new Set(["if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}"]);
    ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
    NON_PATH_ARGS = /* @__PURE__ */ new Set([
      "echo",
      "printf",
      "print",
      "export",
      "alias",
      "unalias",
      "true",
      "false",
      "sleep",
      "kill",
      "exit",
      "return",
      "set",
      "unset",
      "read",
      "type",
      "which",
      "hash",
      "jobs",
      "wait",
      "shift",
      "trap",
      "ulimit",
      "umask",
      "history"
    ]);
    WRITE_ARGS = /* @__PURE__ */ new Set(["touch", "mkdir", "rm", "rmdir", "tee", "truncate", "chmod", "chown", "chgrp", "unlink", "shred"]);
    LIST_ARGS = /* @__PURE__ */ new Set(["ls", "dir", "stat", "file", "test", "[", "[[", "wc", "realpath", "readlink", "basename", "dirname"]);
    INTERPRETERS = /^(?:bash|sh|zsh|dash|ksh|fish|python[0-9.]*|node|nodejs|deno|bun|perl|ruby|php|lua|osascript|pwsh|powershell)$/;
    SHELLS = /^(?:bash|sh|zsh|dash|ksh)$/;
    EVAL_COMMANDS = /* @__PURE__ */ new Set(["eval", "source", ".", "xargs", "parallel"]);
    INTERPRETER_SPECS = [
      { re: /^perl$/, inline: ["-e", "-E"], valued: [] },
      { re: /^ruby$/, inline: ["-e"], valued: ["-r", "-I", "-C", "-E", "-W", "-x", "-F"] },
      { re: /^python[0-9.]*$/, inline: ["-c"], valued: ["-W", "-X"], module: "-m" },
      {
        re: /^(?:node|nodejs|bun)$/,
        inline: ["-e", "--eval", "-p", "--print"],
        valued: ["-r", "--require", "--import", "--loader", "-C", "--conditions", "--input-type", "--title"]
      },
      { re: /^deno$/, inline: ["eval"], valued: [] },
      { re: /^php$/, inline: ["-r"], valued: ["-d", "-c", "-B", "-R", "-E"] },
      { re: /^(?:lua|osascript)$/, inline: ["-e"], valued: ["-l"] },
      { re: /^(?:pwsh|powershell)$/, inline: ["-Command", "-c"], valued: ["-File", "-f"] }
    ];
    GIT_CONTENT = /* @__PURE__ */ new Set([
      "diff",
      "show",
      "log",
      "grep",
      "blame",
      "annotate",
      "cat-file",
      "archive",
      "format-patch",
      "whatchanged",
      "stash",
      "fast-export",
      "reflog",
      "range-diff",
      "notes"
    ]);
    uniqueCwds = (c) => [...new Set(c)];
    GIT_NAMES_ONLY = ["--stat", "--name-only", "--name-status", "--numstat", "--shortstat", "--quiet", "--no-patch", "-s", "--summary", "--dirstat"];
    GIT_PATCH = /^(?:-p|-u|--patch|--patch-with-stat|--patch-with-raw|-U\d*|--unified(?:=.*)?|--full-diff|-L.*)$/;
    GIT_GLOBAL_VALUED = /* @__PURE__ */ new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path", "--list-cmds"]);
    JS_RUNTIMES = /^(?:node|nodejs|bun|deno)$/;
    PACKAGE_MANAGERS = /^(?:npx|pnpx|bunx|pnpm|yarn|npm|bun)$/;
    RUNNER_VALUED = /* @__PURE__ */ new Set([
      "-p",
      "--package",
      "-c",
      "--call",
      "--filter",
      "-F",
      "-C",
      "--dir",
      "--cwd",
      "--prefix",
      "-w",
      "--workspace",
      "--userconfig",
      "--registry",
      "--cache"
    ]);
  }
});

// src/vault/placeholder.ts
import { createHmac } from "crypto";
function placeholderFor(secret, salt, hexLen = 12) {
  const digest2 = createHmac("sha256", salt).update(secret).digest("hex");
  return `${PLACEHOLDER_PREFIX}${digest2.slice(0, hexLen)}`;
}
var PLACEHOLDER_PREFIX, PLACEHOLDER_LENGTHS, PLACEHOLDER_RE;
var init_placeholder = __esm({
  "src/vault/placeholder.ts"() {
    "use strict";
    PLACEHOLDER_PREFIX = "SECRETGATE_";
    PLACEHOLDER_LENGTHS = [16, 12];
    PLACEHOLDER_RE = /SECRETGATE_[0-9a-f]{12,16}/g;
  }
});

// src/vault/vault.ts
import { randomBytes as randomBytes2 } from "crypto";
import { chmodSync, closeSync as closeSync2, mkdirSync, openSync as openSync2, readFileSync, renameSync as renameSync2, statSync as statSync2, unlinkSync } from "fs";
import { homedir as homedir2 } from "os";
import { join as join2 } from "path";
function defaultVaultHome() {
  return process.env.SECRETGATE_HOME ?? join2(homedir2(), ".secretgate");
}
function withLock(lockPath, fn) {
  const deadline = Date.now() + LOCK_WAIT_MS;
  let fd;
  while (fd === void 0) {
    try {
      fd = openSync2(lockPath, "wx", 384);
    } catch (err) {
      if (err.code !== "EEXIST") throw err;
      try {
        if (Date.now() - statSync2(lockPath).mtimeMs > LOCK_STALE_MS) unlinkSync(lockPath);
      } catch {
      }
      if (Date.now() > deadline) throw new Error("vault is locked by another secretgate process");
      Atomics.wait(sleeper, 0, 0, 5);
    }
  }
  try {
    return fn();
  } finally {
    closeSync2(fd);
    try {
      unlinkSync(lockPath);
    } catch {
    }
  }
}
var LOCK_WAIT_MS, LOCK_STALE_MS, sleeper, Vault;
var init_vault = __esm({
  "src/vault/vault.ts"() {
    "use strict";
    init_fs_atomic();
    init_placeholder();
    LOCK_WAIT_MS = 3e3;
    LOCK_STALE_MS = 1e4;
    sleeper = new Int32Array(new SharedArrayBuffer(4));
    Vault = class {
      home;
      vaultPath;
      saltValue;
      constructor(home = defaultVaultHome()) {
        this.home = home;
        this.vaultPath = join2(home, "vault.json");
      }
      ensureHome() {
        mkdirSync(this.home, { recursive: true, mode: 448 });
      }
      salt() {
        if (this.saltValue) return this.saltValue;
        this.ensureHome();
        const saltPath = join2(this.home, "salt");
        try {
          this.saltValue = readFileSync(saltPath, "utf8").trim();
        } catch {
          this.saltValue = randomBytes2(32).toString("hex");
          writeFileAtomic(saltPath, this.saltValue, 384);
        }
        if (!this.saltValue) throw new Error(`empty salt file: ${saltPath}`);
        return this.saltValue;
      }
      // A missing vault is an empty one. An unreadable or malformed one is too —
      // a corrupt vault must never break a hook — but it is reported, so the next
      // write can set it aside instead of silently replacing every mapping in it.
      read() {
        let raw;
        try {
          raw = readFileSync(this.vaultPath, "utf8");
        } catch {
          return { file: { version: 1, entries: {} }, corrupt: false };
        }
        try {
          const parsed = JSON.parse(raw);
          if (parsed && parsed.version === 1 && parsed.entries && typeof parsed.entries === "object") return { file: parsed, corrupt: false };
        } catch {
        }
        return { file: { version: 1, entries: {} }, corrupt: true };
      }
      // Keep the unreadable file (it may hold the only copy of mappings still in
      // use) under a name nothing reads, before a fresh vault takes its place.
      setAside() {
        const aside = `${this.vaultPath}.corrupt-${(/* @__PURE__ */ new Date()).toISOString().replaceAll(/[:.]/g, "-")}-${randomBytes2(2).toString("hex")}`;
        renameSync2(this.vaultPath, aside);
        chmodSync(aside, 384);
      }
      // A read-merge-write cycle under the vault lock, so concurrent hook
      // processes (tool calls in flight) never drop each other's entries.
      recordSecret(secret, ruleId, source) {
        return this.recordSecrets([{ secret, ruleId, source }])[0];
      }
      /** Record many secrets in ONE locked read-merge-write cycle (a tool output
       *  can carry thousands); returns their placeholders, in order. */
      recordSecrets(items) {
        if (items.length === 0) return [];
        this.ensureHome();
        return withLock(`${this.vaultPath}.lock`, () => {
          const salt = this.salt();
          const { file, corrupt } = this.read();
          let dirty = false;
          const placeholders = items.map(({ secret, ruleId, source }) => {
            let placeholder = "";
            for (const hexLen of [12, 16]) {
              placeholder = placeholderFor(secret, salt, hexLen);
              const existing = file.entries[placeholder];
              if (!existing || existing.secret === secret) break;
            }
            const entry = file.entries[placeholder];
            if (entry && entry.secret === secret) {
              if (!entry.sources.includes(source)) {
                entry.sources.push(source);
                dirty = true;
              }
            } else {
              file.entries[placeholder] = { secret, ruleId, firstSeen: (/* @__PURE__ */ new Date()).toISOString(), sources: [source] };
              dirty = true;
            }
            return placeholder;
          });
          if (dirty) {
            if (corrupt) this.setAside();
            writeFileAtomic(this.vaultPath, JSON.stringify(file, null, 2), 384);
          }
          return placeholders;
        });
      }
      secretFor(placeholder) {
        return this.lookup()(placeholder);
      }
      /** A placeholder → secret resolver over ONE read of the vault, for callers
       *  that resolve many placeholders at once. */
      lookup() {
        const { entries } = this.read().file;
        return (placeholder) => Object.hasOwn(entries, placeholder) ? entries[placeholder]?.secret : void 0;
      }
      list() {
        return Object.entries(this.read().file.entries).map(([placeholder, e]) => ({
          placeholder,
          ruleId: e.ruleId,
          firstSeen: e.firstSeen,
          sources: e.sources
        }));
      }
      clear() {
        this.ensureHome();
        withLock(`${this.vaultPath}.lock`, () => writeFileAtomic(this.vaultPath, JSON.stringify({ version: 1, entries: {} }, null, 2), 384));
      }
    };
  }
});

// src/paths.ts
import { lstatSync, readdirSync as readdirSync2, readFileSync as readFileSync2, realpathSync as realpathSync2, statSync as statSync3 } from "fs";
import { homedir as homedir3 } from "os";
import { basename as basename2, dirname as dirname2, isAbsolute as isAbsolute2, join as join3, relative, resolve as resolve2, sep } from "path";
function expandHome(p) {
  if (p === "~") return homedir3();
  if (p.startsWith("~/")) return join3(homedir3(), p.slice(2));
  return p;
}
function exists(p) {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
}
function isDirectory(p) {
  try {
    return statSync3(p).isDirectory();
  } catch {
    return false;
  }
}
function globStaticDir(glob) {
  const idx = glob.search(/[*?[{]/);
  return idx === -1 ? glob : dirname2(`${glob.slice(0, idx)}x`);
}
function canonical(p) {
  const abs = resolve2(expandHome(p));
  const memo = pathMemo?.get(abs);
  if (memo !== void 0) return memo;
  let head = abs;
  const tail = [];
  let out;
  for (; ; ) {
    try {
      out = join3(realpathSync2(head), ...[...tail].reverse());
      break;
    } catch {
      const parent = dirname2(head);
      if (parent === head) {
        out = abs;
        break;
      }
      tail.push(basename2(head));
      head = parent;
    }
  }
  pathMemo?.set(abs, out);
  return out;
}
function withPathCache(fn) {
  if (pathMemo) return fn();
  pathMemo = /* @__PURE__ */ new Map();
  try {
    return fn();
  } finally {
    pathMemo = void 0;
  }
}
function fold(p) {
  return CASE_INSENSITIVE_FS ? p.toLowerCase() : p;
}
function covers(dir, p) {
  const a = fold(canonical(dir));
  const b = fold(canonical(p));
  return a === b || b.startsWith(a.endsWith(sep) ? a : a + sep);
}
function sensitivePathMatch(path, allowlist, cwd = process.cwd(), opts = {}) {
  const normalized = expandHome(path.replaceAll("\\", "/"));
  const absolute2 = resolve2(cwd, normalized).replaceAll("\\", "/");
  const real = canonical(absolute2).replaceAll("\\", "/");
  const spellings = [.../* @__PURE__ */ new Set([normalized, absolute2, real])];
  const resolvedForms = [absolute2, real, relative(cwd, absolute2).replaceAll("\\", "/"), relative(canonical(cwd), real).replaceAll("\\", "/")];
  if (resolvedForms.some((p) => !p.split("/").includes("..") && isAllowedPath(p, allowlist))) return void 0;
  const vaultHome = defaultVaultHome();
  if (covers(join3(vaultHome, "vault.json"), real) || covers(join3(vaultHome, "salt"), real)) return "secretgate vault";
  const inside = relative(canonical(cwd), real).replaceAll("\\", "/");
  if ((opts.asIfPresent || exists(real)) && !inside.startsWith("../") && inside !== ".." && !isAbsolute2(inside) && inside.split("/").slice(0, -1).some((seg) => FIXTURE_DIRS.has(seg.toLowerCase())))
    return void 0;
  for (const p of spellings) {
    if (EXEMPT_GLOBS.some((g) => pathMatchesGlob(p, g, true))) continue;
    const hit = SENSITIVE_GLOBS.find((g) => pathMatchesGlob(p, g, true));
    if (hit) return hit;
  }
  return void 0;
}
function isContentCommand(command) {
  return CONTENT_COMMANDS.has(command) || PYTHON.test(command) || isGitContentCommand(command);
}
function sensitiveShellRead(analysis, allowlist, cwd) {
  for (const ref of analysis.refs) {
    if (ref.kind === "write" || ref.kind === "list" || ref.kind === "exec") continue;
    if (ref.fromOption && INTERPRETER_CONTENT.test(ref.command)) continue;
    if (ALIASING.has(ref.command)) {
      if (ref.aliasTo !== void 0 && sensitivePathMatch(ref.aliasTo, allowlist, cwd, { asIfPresent: true })) continue;
    } else if (!ref.redirect && !ref.walk && !isContentCommand(ref.command)) continue;
    const moved = ref.walk?.aliasTo;
    if (sensitivePathMatch(ref.path, allowlist, cwd) && !(moved && !isDirectory(ref.path) && staysSensitive(aliasOf(moved, ref.path), allowlist, cwd)))
      return { raw: ref.raw };
    if (ref.walk && isDirectory(ref.path)) {
      const below = sensitiveFileBelow(ref.path, ref.walk, allowlist, cwd);
      if (below === "overflow") return { raw: ref.raw, tooMany: true };
      if (below) return { raw: ref.raw, below };
    }
  }
  return void 0;
}
function walkTree(root, visit2, limit = TREE_LIMIT) {
  let seen = 0;
  const stack = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    let entries;
    try {
      entries = readdirSync2(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (++seen > limit) return "overflow";
      const abs = join3(current, e.name);
      const v = visit2(abs, e);
      if (v === "stop") return "stopped";
      if (v !== "skip" && e.isDirectory()) stack.push(abs);
    }
  }
  return "complete";
}
function ignoreRules(dir) {
  let text;
  try {
    text = readFileSync2(join3(dir, ".gitignore"), "utf8");
  } catch {
    return [];
  }
  const rules = [];
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.replace(/(?<!\\)\s+$/, "");
    if (line === "" || line.startsWith("#")) continue;
    const negate = line.startsWith("!");
    if (negate) line = line.slice(1);
    const dirOnly = line.endsWith("/");
    if (dirOnly) line = line.slice(0, -1);
    const anchored = line.includes("/");
    line = line.replace(/^\//, "");
    if (line === "") continue;
    rules.push({ base: dir, glob: anchored ? line : `**/${line}`, negate, dirOnly });
  }
  return rules;
}
function ignoredBy(rules, abs, isDir) {
  let ignored = false;
  for (const r of rules) {
    if (r.dirOnly && !isDir) continue;
    if (pathMatchesGlob(relative(r.base, abs).replaceAll("\\", "/"), r.glob)) ignored = !r.negate;
  }
  return ignored;
}
function repositoryRoot(dir) {
  for (let d = resolve2(dir); ; d = dirname2(d)) {
    if (exists(join3(d, ".git"))) return d;
    if (dirname2(d) === d) return void 0;
  }
}
function sensitiveFileBelow(dir, spec, allowlist, cwd) {
  const rules = /* @__PURE__ */ new Map();
  const top = spec.ignore ? repositoryRoot(dir) : void 0;
  spec = { ...spec, ignore: top !== void 0 };
  if (top !== void 0) {
    const chain = [];
    for (let d = resolve2(dir); ; d = dirname2(d)) {
      chain.unshift(...ignoreRules(d));
      if (d === top || dirname2(d) === d) break;
    }
    rules.set(canonical(dir), chain);
  }
  let hit;
  const result = walkTree(canonical(dir), (abs, e) => {
    if (e.name === ".git") return "skip";
    if (!spec.hidden && e.name.startsWith(".")) return "skip";
    const parentRules = rules.get(dirname2(abs));
    if (spec.ignore && parentRules && ignoredBy(parentRules, abs, e.isDirectory())) return "skip";
    if (e.isDirectory()) {
      if (spec.excludeDir.some((g) => pathMatchesGlob(e.name, g))) return "skip";
      if (spec.ignore) rules.set(abs, [...parentRules ?? [], ...ignoreRules(abs)]);
      return void 0;
    }
    if (spec.include.length > 0 && !spec.include.some((g) => pathMatchesGlob(e.name, g))) return void 0;
    if (spec.exclude.some((g) => pathMatchesGlob(e.name, g))) return void 0;
    if (!e.isSymbolicLink() && !SENSITIVE_GLOBS.some((g) => pathMatchesGlob(abs, g, true))) return void 0;
    if (sensitivePathMatch(abs, allowlist, cwd)) {
      if (spec.aliasTo && staysSensitive(aliasOf(spec.aliasTo, abs), allowlist, cwd)) return void 0;
      hit = abs;
      return "stop";
    }
    return void 0;
  });
  if (result === "overflow" && spec.aliasTo && staysSensitive(aliasOf(spec.aliasTo, join3(canonical(dir), ".env")), allowlist, cwd)) return void 0;
  return result === "overflow" ? "overflow" : hit;
}
var SENSITIVE_GLOBS, FIXTURE_DIRS, EXEMPT_GLOBS, CASE_INSENSITIVE_FS, pathMemo, CONTENT_COMMANDS, PYTHON, INTERPRETER_CONTENT, ALIASING, staysSensitive, TREE_LIMIT;
var init_paths = __esm({
  "src/paths.ts"() {
    "use strict";
    init_allowlist();
    init_shell_paths();
    init_vault();
    SENSITIVE_GLOBS = [
      "**/.env",
      "**/.env.*",
      "**/*.pem",
      "**/*.key",
      "**/id_rsa*",
      "**/id_ed25519*",
      "**/id_ecdsa*",
      "**/.aws/**",
      "**/.ssh/**",
      "**/.kube/config",
      "**/.npmrc",
      "**/.netrc",
      "**/.docker/config.json",
      "**/credentials.json",
      "**/.envrc",
      "**/.dev.vars",
      "**/.git-credentials",
      "**/.pgpass",
      "**/.pypirc",
      "**/*.p12",
      "**/*.pfx",
      "**/*.tfstate",
      "**/*.tfstate.backup"
    ];
    FIXTURE_DIRS = /* @__PURE__ */ new Set([
      "test",
      "tests",
      "__tests__",
      "spec",
      "specs",
      "fixture",
      "fixtures",
      "__fixtures__",
      "testdata",
      "test-data",
      "test_data",
      "mocks",
      "__mocks__",
      "examples",
      "samples"
    ]);
    EXEMPT_GLOBS = ["**/.env.example", "**/.env.sample", "**/.env.template", "**/.env.dist", "**/.env.defaults", "**/*.pub"];
    CASE_INSENSITIVE_FS = process.platform === "darwin" || process.platform === "win32";
    CONTENT_COMMANDS = /* @__PURE__ */ new Set([
      "cat",
      "head",
      "tail",
      "less",
      "more",
      "bat",
      "batcat",
      "xxd",
      "od",
      "strings",
      "hexdump",
      "nl",
      "tac",
      "base64",
      "base32",
      "sed",
      "awk",
      "gawk",
      "grep",
      "egrep",
      "fgrep",
      "rg",
      "ag",
      "ack",
      "printf",
      "print",
      "sort",
      "uniq",
      "cut",
      "tr",
      "jq",
      "yq",
      "diff",
      "cmp",
      "comm",
      "paste",
      "fold",
      "fmt",
      "column",
      "rev",
      "expand",
      "unexpand",
      "iconv",
      "split",
      "look",
      "cp",
      "ditto",
      "install",
      "dd",
      "rsync",
      "scp",
      "tar",
      "zip",
      "gzip",
      "bzip2",
      "xz",
      "zstd",
      "source",
      ".",
      "curl",
      "wget",
      "http",
      "https",
      "xh",
      "nc",
      "ncat",
      "openssl",
      "gpg",
      "vim",
      "vi",
      "nano",
      "emacs",
      // Interpreters run their program and hand it the other files to read
      // (`perl -pe1 .env`, `python3 tool.py .env`); `xargs -a FILE` reads FILE.
      "perl",
      "ruby",
      "node",
      "nodejs",
      "deno",
      "bun",
      "php",
      "lua",
      "xargs"
    ]);
    PYTHON = /^python[0-9.]*$/;
    INTERPRETER_CONTENT = /^(?:perl|ruby|node|nodejs|deno|bun|php|lua|python[0-9.]*)$/;
    ALIASING = /* @__PURE__ */ new Set(["ln", "mv"]);
    staysSensitive = (name, allowlist, cwd) => sensitivePathMatch(name, allowlist, cwd, { asIfPresent: true }) !== void 0;
    TREE_LIMIT = 2e4;
  }
});

// src/verifier/config.ts
function readVerifierConfig(raw) {
  if (raw === void 0) return VERIFIER_OFF;
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return { ...VERIFIER_OFF, invalid: "verifier must be an object" };
  const v = raw;
  const unknown = Object.keys(v).find((k) => k !== "enabled" && k !== "threshold");
  if (unknown !== void 0) return { ...VERIFIER_OFF, invalid: `verifier.${unknown} is not a known key (enabled, threshold)` };
  if (v.enabled !== void 0 && typeof v.enabled !== "boolean") return { ...VERIFIER_OFF, invalid: "verifier.enabled must be true or false" };
  if (v.threshold !== void 0 && !THRESHOLD_PRESETS.includes(v.threshold))
    return { ...VERIFIER_OFF, invalid: 'verifier.threshold must be "f1", "f05" or "f2"' };
  return { enabled: v.enabled === true, threshold: v.threshold ?? "f1" };
}
var THRESHOLD_PRESETS, VERIFIER_OFF;
var init_config = __esm({
  "src/verifier/config.ts"() {
    "use strict";
    THRESHOLD_PRESETS = ["f1", "f05", "f2"];
    VERIFIER_OFF = { enabled: false, threshold: "f1" };
  }
});

// src/config.ts
import { createHash as createHash2 } from "crypto";
import { existsSync, mkdirSync as mkdirSync2, readFileSync as readFileSync3, statSync as statSync4 } from "fs";
import { homedir as homedir4 } from "os";
import { dirname as dirname3, join as join4, resolve as resolve3 } from "path";
function readJsonFile(path) {
  let bytes;
  try {
    bytes = readFileSync3(path);
  } catch {
    return { ok: false, missing: true, message: "unreadable" };
  }
  const raw = bytes.toString("utf8");
  const errors = [];
  const value = parse2(raw, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length > 0) {
    const e = errors[0];
    const line = raw.slice(0, e.offset).split("\n").length;
    return { ok: false, missing: false, message: `not valid JSON: ${printParseErrorCode(e.error)} at line ${line}` };
  }
  return { ok: true, value, hash: sha256Bytes(bytes) };
}
function ownedByCurrentUser(file) {
  if (typeof process.getuid !== "function") return true;
  try {
    return statSync4(file).uid === process.getuid();
  } catch {
    return false;
  }
}
function strings(v) {
  return Array.isArray(v) ? v.filter((x) => typeof x === "string" && x.length > 0) : [];
}
function validateAllowlist(v, where) {
  if (v === void 0) return {};
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error(`${where} must be an object`);
  const a = v;
  for (const key of ["sha256", "rules", "paths"]) {
    if (a[key] !== void 0 && !isStringArray(a[key])) throw new Error(`${where}.${key} must be an array of non-empty strings`);
  }
  return { sha256: a.sha256, rules: a.rules, paths: a.paths };
}
function validateScope(v, root, file) {
  if (v === void 0) return void 0;
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error("scope must be an object");
  const s = v;
  for (const key of Object.keys(s))
    if (!["allow", "deny", "bash", "temp"].includes(key)) throw new Error(`scope.${key} is not a known key (allow, deny, bash, temp)`);
  if (s.temp !== void 0 && typeof s.temp !== "boolean") throw new Error("scope.temp must be true or false");
  if (s.allow !== void 0 && !isStringArray(s.allow)) throw new Error("scope.allow must be an array of non-empty glob strings");
  if (s.deny !== void 0 && !isStringArray(s.deny)) throw new Error("scope.deny must be an array of non-empty glob strings");
  if (s.bash !== void 0 && s.bash !== "paths" && s.bash !== "strict") throw new Error('scope.bash must be "paths" or "strict"');
  if (s.allow === void 0 && s.deny === void 0) throw new Error("scope needs an allow or a deny list");
  return {
    root,
    allow: s.allow,
    deny: s.deny,
    bash: s.bash ?? "paths",
    temp: s.temp !== false,
    file
  };
}
function projectConfigFiles(cwd) {
  const files = [];
  const home = resolve3(homedir4());
  let dir = resolve3(cwd);
  for (; ; ) {
    if (dir === home) break;
    const file = join4(dir, ".secretgate.json");
    if (existsSync(file) && ownedByCurrentUser(file)) files.push(file);
    if (existsSync(join4(dir, ".git"))) break;
    const parent = dirname3(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return files;
}
function loadConfig(cwd) {
  const home = defaultVaultHome();
  const baseRead = readJsonFile(join4(home, "config.json"));
  const base = baseRead.ok && baseRead.value && typeof baseRead.value === "object" ? baseRead.value : {};
  const allowRead = readJsonFile(join4(home, "allowlist.json"));
  const allow = allowRead.ok && allowRead.value && typeof allowRead.value === "object" ? allowRead.value : {};
  const merged = { sha256: strings(allow.sha256), rules: strings(allow.rules), paths: strings(allow.paths) };
  const forScan = { sha256: [...merged.sha256], rules: [...merged.rules], paths: [...merged.paths] };
  const scopes = [];
  const untrusted = [];
  let error;
  const trust = cwd ? readTrust() : {};
  const starts = [cwd, process.env.CLAUDE_PROJECT_DIR].filter((d) => typeof d === "string" && d.length > 0);
  const files = [...new Set(starts.flatMap((d) => projectConfigFiles(d)))];
  for (const file of cwd ? files : []) {
    const read = readJsonFile(file);
    try {
      if (!read.ok) throw new Error(read.message);
      if (read.value === null || typeof read.value !== "object" || Array.isArray(read.value)) throw new Error("must be a JSON object");
      const project = read.value;
      const list = validateAllowlist(project.allowlist, "allowlist");
      const scope = validateScope(project.scope, canonical(dirname3(file)), file);
      const entries = (list.sha256?.length ?? 0) + (list.rules?.length ?? 0) + (list.paths?.length ?? 0);
      const targets = trust[canonical(file)] === read.hash ? [merged, forScan] : [forScan];
      if (entries > 0 && targets.length === 1) untrusted.push(file);
      for (const t of targets) {
        t.sha256.push(...list.sha256 ?? []);
        t.rules.push(...list.rules ?? []);
        t.paths.push(...list.paths ?? []);
      }
      if (scope) scopes.push(scope);
    } catch (err) {
      error ??= { file, message: err instanceof Error ? err.message : String(err) };
    }
  }
  return {
    restoreBash: base.restoreBash === true,
    hybrid: base.hybrid === "off" ? "off" : "auto",
    // Only the user's own config.json: a repository cannot switch it on or off.
    verifier: readVerifierConfig(base.verifier),
    allowlist: merged,
    scanAllowlist: forScan,
    untrusted,
    scopes,
    ...error ? { error } : {}
  };
}
function trustPath() {
  return join4(defaultVaultHome(), "trusted.json");
}
function fileHash(file) {
  try {
    return sha256Bytes(readFileSync3(file));
  } catch {
    return void 0;
  }
}
function readTrust() {
  const read = readJsonFile(trustPath());
  if (!read.ok || !read.value || typeof read.value !== "object") return {};
  const files = read.value.files;
  return files && typeof files === "object" && !Array.isArray(files) ? files : {};
}
function setTrust(files, revoke = false) {
  const trust = readTrust();
  for (const file of files) {
    const key = canonical(file);
    const hash = fileHash(file);
    if (revoke || !hash) delete trust[key];
    else trust[key] = hash;
  }
  mkdirSync2(defaultVaultHome(), { recursive: true, mode: 448 });
  writeFileAtomic(trustPath(), JSON.stringify({ version: 1, files: trust }, null, 2), 384);
}
function allowlistPath() {
  return join4(defaultVaultHome(), "allowlist.json");
}
var sha256Bytes, isStringArray;
var init_config2 = __esm({
  "src/config.ts"() {
    "use strict";
    init_main();
    init_fs_atomic();
    init_paths();
    init_vault();
    init_config();
    sha256Bytes = (bytes) => createHash2("sha256").update(bytes).digest("hex");
    isStringArray = (v) => Array.isArray(v) && v.every((x) => typeof x === "string" && x.trim().length > 0);
  }
});

// src/engine/entropy.ts
function shannonEntropy(s) {
  if (s.length === 0) return 0;
  const freq = /* @__PURE__ */ new Map();
  for (const ch of s) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = s.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
var init_entropy = __esm({
  "src/engine/entropy.ts"() {
    "use strict";
  }
});

// src/self.ts
import { chmodSync as chmodSync2, copyFileSync, existsSync as existsSync4, mkdirSync as mkdirSync5, realpathSync as realpathSync3, renameSync as renameSync3, rmSync as rmSync3 } from "fs";
import { basename as basename5, delimiter as delimiter2, dirname as dirname5, isAbsolute as isAbsolute4, join as join9 } from "path";
import { fileURLToPath } from "url";
function currentContext() {
  const modulePath = fileURLToPath(import.meta.url);
  const execPath = selfForm(modulePath) === "binary" ? process.execPath : stableRuntime(process.execPath);
  return { modulePath, execPath, home: defaultVaultHome() };
}
function stableRuntime(execPath, pathEnv = process.env.PATH ?? "", stableDirs = STABLE_BIN_DIRS) {
  let real;
  try {
    real = realpathSync3(execPath);
  } catch {
    return execPath;
  }
  const stable = new Set(stableDirs);
  for (const dir of pathEnv.split(delimiter2)) {
    if (!stable.has(dir)) continue;
    for (const name of [basename5(execPath), "node"]) {
      const candidate = join9(dir, name);
      try {
        if (isAbsolute4(candidate) && realpathSync3(candidate) === real) return candidate;
      } catch {
      }
    }
  }
  return execPath;
}
function selfForm(modulePath) {
  if (modulePath.startsWith("/$bunfs/") || /^[A-Za-z]:[\\/]~BUN[\\/]/.test(modulePath)) return "binary";
  return modulePath.endsWith(".mjs") ? "bundle" : "dev";
}
function pinnedBinaryPath(home) {
  return join9(home, "bin", "secretgate");
}
function pinnedBundlePath(home) {
  return join9(home, "bin", "secretgate.mjs");
}
function commandLine(inv) {
  return [inv.file === "node" ? "node" : `"${inv.file}"`, ...inv.args.map((a) => `"${a}"`)].join(" ");
}
function selfInvocation(ctx = currentContext()) {
  const form = selfForm(ctx.modulePath);
  const pinned = form === "binary" ? pinnedBinaryPath(ctx.home) : form === "bundle" ? pinnedBundlePath(ctx.home) : void 0;
  if (pinned && existsSync4(pinned)) return form === "binary" ? { file: pinned, args: [] } : { file: ctx.execPath, args: [pinned] };
  return runningInvocation(ctx);
}
function runningInvocation(ctx = currentContext()) {
  const form = selfForm(ctx.modulePath);
  if (form === "binary") return { file: ctx.execPath, args: [] };
  if (form === "bundle") return { file: ctx.execPath, args: [ctx.modulePath] };
  return { file: "node", args: [join9(dirname5(ctx.modulePath), "main.ts")] };
}
function samePath(a, b) {
  try {
    return realpathSync3(a) === realpathSync3(b);
  } catch {
    return false;
  }
}
function atomicCopy(source, target) {
  const tmp = `${target}.${process.pid}.tmp`;
  try {
    copyFileSync(source, tmp);
    chmodSync2(tmp, 493);
    renameSync3(tmp, target);
  } catch (err) {
    rmSync3(tmp, { force: true });
    throw err;
  }
}
function pinSelf(ctx = currentContext()) {
  const form = selfForm(ctx.modulePath);
  if (form === "dev") return selfInvocation(ctx);
  const [source, target] = form === "binary" ? [ctx.execPath, pinnedBinaryPath(ctx.home)] : [ctx.modulePath, pinnedBundlePath(ctx.home)];
  mkdirSync5(dirname5(target), { recursive: true, mode: 448 });
  if (!samePath(source, target)) atomicCopy(source, target);
  return form === "binary" ? { file: target, args: [] } : { file: ctx.execPath, args: [target] };
}
function commandWords(command) {
  return [...command.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => m[1] ?? m[2]);
}
function hookProgram(command) {
  const words = commandWords(command);
  const first = words[0] && JS_RUNTIME.test(basename5(words[0])) ? words[1] : words[0];
  return first && first !== "hook" ? first : void 0;
}
function hookRuntime(command) {
  const first = commandWords(command)[0];
  return first && JS_RUNTIME.test(basename5(first)) ? first : void 0;
}
var STABLE_BIN_DIRS, JS_RUNTIME;
var init_self = __esm({
  "src/self.ts"() {
    "use strict";
    init_vault();
    STABLE_BIN_DIRS = ["/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin", "/opt/local/bin", "/usr/bin", "/snap/bin"];
    JS_RUNTIME = /^(?:node|nodejs|bun)(?:\.exe)?$/;
  }
});

// src/verifier/child.ts
import { spawnSync } from "child_process";
import { dirname as dirname6, join as join10 } from "path";
import { pathToFileURL } from "url";
function childInvocation() {
  const ctx = currentContext();
  if (selfForm(ctx.modulePath) !== "dev") return runningInvocation(ctx);
  const src = dirname6(ctx.modulePath);
  return {
    file: process.execPath,
    args: [
      "--experimental-transform-types",
      "--no-warnings",
      "--import",
      pathToFileURL(join10(src, "..", "scripts", "ts-resolve.mjs")).href,
      join10(src, "main.ts")
    ]
  };
}
function spawnJob(job, hardMs, inv = childInvocation()) {
  const t0 = performance.now();
  const ms = () => performance.now() - t0;
  try {
    const r = spawnSync(inv.file, [...inv.args, "__verifier-job"], {
      input: JSON.stringify(job),
      timeout: hardMs,
      killSignal: "SIGKILL",
      maxBuffer: 64 * 1024 * 1024,
      windowsHide: true,
      encoding: "utf8"
    });
    if (r.error) return { ok: false, why: r.error.code === "ETIMEDOUT" ? "hard bound" : "could not start", ms: ms() };
    if (r.signal) return { ok: false, why: `killed (${r.signal})`, ms: ms() };
    if (r.status !== 0) return { ok: false, why: `exit ${r.status}`, ms: ms() };
    const parsed = JSON.parse(r.stdout);
    return isResult(parsed) ? { ok: true, result: parsed, ms: ms() } : { ok: false, why: "malformed answer", ms: ms() };
  } catch {
    return { ok: false, why: "malformed answer", ms: ms() };
  }
}
function runJobBounded(job, hardMs) {
  try {
    return runner(job, hardMs);
  } catch {
    return { ok: false, why: "runner error", ms: 0 };
  }
}
var isResult, runner;
var init_child = __esm({
  "src/verifier/child.ts"() {
    "use strict";
    init_self();
    isResult = (v) => {
      const r = v;
      return r !== null && typeof r === "object" && r.v === 1 && Array.isArray(r.accepted) && r.accepted.every(
        (a) => Number.isInteger(a?.i) && Number.isInteger(a.start) && a.start >= 0 && Number.isInteger(a.end) && a.end > a.start && typeof a.rule === "string"
      ) && typeof r.summary === "string";
    };
    runner = (job, hardMs) => spawnJob(job, hardMs);
  }
});

// src/verifier/common.ts
import { appendFileSync, writeSync as writeSync2 } from "fs";
import { isAbsolute as isAbsolute5, relative as relative4, resolve as resolve6, sep as sep3 } from "path";
function repositoryPath(file, cwd) {
  if (typeof file !== "string" || file.length === 0) return void 0;
  const abs = resolve6(cwd, file);
  const root = repositoryRoot(cwd) ?? resolve6(cwd);
  const rel = relative4(root, abs);
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep3}`) || isAbsolute5(rel)) return void 0;
  return rel.split(sep3).join("/");
}
function debugFromEnv() {
  const d = process.env.SECRETGATE_DEBUG ?? "";
  if (!/(?:^|,)(?:verifier|1|all)(?:,|$)/.test(d)) return void 0;
  const file = process.env.SECRETGATE_DEBUG_FILE;
  return (line) => {
    try {
      if (file) appendFileSync(file, `secretgate verifier: ${line}
`, { mode: 384 });
      else writeSync2(2, `secretgate verifier: ${line}
`);
    } catch {
    }
  };
}
var VERIFIER_RULE_ID, VERIFIER_HARD_MS;
var init_common = __esm({
  "src/verifier/common.ts"() {
    "use strict";
    init_paths();
    VERIFIER_RULE_ID = "verifier:s6-secrets";
    VERIFIER_HARD_MS = 1e3;
  }
});

// src/verifier/hook.ts
var hook_exports = {};
__export(hook_exports, {
  HANDLED_MAX_AGE_MS: () => HANDLED_MAX_AGE_MS,
  PRUNE_MAX_ENTRIES: () => PRUNE_MAX_ENTRIES,
  REDACT_AGAIN_MS: () => REDACT_AGAIN_MS,
  VERIFIER_RULE_ID: () => VERIFIER_RULE_ID,
  applicableSpan: () => applicableSpan,
  debugFromEnv: () => debugFromEnv,
  pruneHandled: () => pruneHandled,
  recordHandled: () => recordHandled,
  repositoryPath: () => repositoryPath,
  setVerifierClock: () => setVerifierClock,
  takeHandled: () => takeHandled,
  verifierNow: () => verifierNow,
  verifyStrings: () => verifyStrings
});
import { createHash as createHash4 } from "crypto";
import { appendFileSync as appendFileSync2, lstatSync as lstatSync2, mkdirSync as mkdirSync6, opendirSync, readFileSync as readFileSync6, renameSync as renameSync4, rmSync as rmSync4, unlinkSync as unlinkSync2 } from "fs";
import { basename as basename6, dirname as dirname7, join as join11 } from "path";
function setVerifierClock(c) {
  clock = c ?? realClock;
}
function verifierNow() {
  return clock();
}
function applicableSpan(text, start, end, placeholders) {
  if (!(Number.isInteger(start) && Number.isInteger(end) && start >= 0 && end > start && end <= text.length)) return false;
  if (isLow(text.charCodeAt(start)) && start > 0 && isHigh(text.charCodeAt(start - 1))) return false;
  if (end < text.length && isLow(text.charCodeAt(end)) && isHigh(text.charCodeAt(end - 1))) return false;
  return placeholders.every((p) => !overlaps(p, { start, end }) || start <= p.start && end >= p.end);
}
function verifyStrings(seen, o) {
  const none = { extra: /* @__PURE__ */ new Map(), completed: false, deadline: 0 };
  try {
    if (!o.config.enabled || isDisabledRule(VERIFIER_RULE_ID, o.allowlist)) return none;
    const byText = /* @__PURE__ */ new Map();
    for (const s of seen) if (s.text.length >= 4 && !byText.has(s.text)) byText.set(s.text, s.findings);
    if (byText.size === 0) return { extra: /* @__PURE__ */ new Map(), completed: true, deadline: 0 };
    const texts = [...byText.keys()];
    const job = {
      v: 1,
      texts,
      covered: texts.map((t) => byText.get(t).map((f) => [f.start, f.end])),
      threshold: o.config.threshold,
      ...o.allowlist ? { allowlist: o.allowlist } : {},
      ...o.path !== void 0 ? { path: o.path } : {}
    };
    const out = runJobBounded(job, o.hardMs ?? VERIFIER_HARD_MS);
    if (!out.ok) {
      o.debug?.(`${o.label}: NOTHING judged \u2014 the child ${out.why} after ${out.ms.toFixed(0)} ms; the rules' result stands as with the option off`);
      return none;
    }
    o.debug?.(`${o.label}: child answered in ${out.ms.toFixed(0)} ms; ${out.result.summary}`);
    const deadline = clock() + REDACT_AGAIN_MS;
    const placeholdersOf = /* @__PURE__ */ new Map();
    const placeholders = (text) => {
      let p = placeholdersOf.get(text);
      if (p === void 0) placeholdersOf.set(text, p = [...text.matchAll(PLACEHOLDER2)].map((m) => ({ start: m.index, end: m.index + m[0].length })));
      return p;
    };
    const spans = /* @__PURE__ */ new Map();
    for (const a of out.result.accepted) {
      const text = texts[a.i];
      if (text === void 0 || !applicableSpan(text, a.start, a.end, placeholders(text))) continue;
      const rules = byText.get(text);
      const f = finding(text, a.start, a.end);
      if (rules.some((r) => overlaps(r, f))) continue;
      const list = spans.get(text) ?? [];
      if (!list.some((x) => overlaps(x, f))) list.push(f);
      spans.set(text, list);
    }
    for (const list of spans.values()) list.sort((a, b) => a.start - b.start);
    return { extra: spans, completed: true, deadline };
  } catch {
    return none;
  }
}
function pruneHandled(now = Date.now()) {
  const dir = handledDir();
  try {
    const st = lstatSync2(dir);
    if (!st.isDirectory()) return;
  } catch {
    return;
  }
  let handle;
  try {
    handle = opendirSync(dir);
    for (let seen = 0; seen < PRUNE_MAX_ENTRIES; seen++) {
      const entry = handle.readSync();
      if (entry === null) break;
      if (!RECORD_NAME.test(entry.name)) continue;
      const file = join11(dir, entry.name);
      if (dirname7(file) !== dir) continue;
      try {
        const st = lstatSync2(file);
        if (!(st.isFile() || st.isSymbolicLink())) continue;
        if (now - st.mtimeMs > HANDLED_MAX_AGE_MS) unlinkSync2(file);
      } catch {
      }
    }
  } catch {
  } finally {
    try {
      handle?.closeSync();
    } catch {
    }
  }
}
function recordHandled(session, strings2) {
  const file = sessionFile(session);
  if (file === void 0 || strings2.length === 0) return;
  try {
    mkdirSync6(handledDir(), { recursive: true, mode: 448 });
    pruneHandled();
    appendFileSync2(file, `${[...new Set(strings2.map(digest))].join("\n")}
`, { mode: 384 });
  } catch {
  }
}
function takeHandled(session) {
  const file = sessionFile(session);
  let hashes = /* @__PURE__ */ new Set();
  if (file !== void 0) {
    try {
      const taken = `${file}.${process.pid}.taken`;
      renameSync4(file, taken);
      hashes = new Set(
        readFileSync6(taken, "utf8").split("\n").filter((l) => /^[0-9a-f]{64}$/.test(l))
      );
      rmSync4(taken, { force: true });
    } catch {
    }
    pruneHandled();
  }
  return (s) => hashes.size > 0 && hashes.has(digest(s));
}
var REDACT_AGAIN_MS, realClock, clock, overlaps, PLACEHOLDER2, finding, isHigh, isLow, handledDir, sessionFile, digest, HANDLED_MAX_AGE_MS, PRUNE_MAX_ENTRIES, RECORD_NAME;
var init_hook = __esm({
  "src/verifier/hook.ts"() {
    "use strict";
    init_allowlist();
    init_entropy();
    init_vault();
    init_child();
    init_common();
    init_common();
    REDACT_AGAIN_MS = 250;
    realClock = () => performance.now();
    clock = realClock;
    overlaps = (a, b) => a.start < b.end && b.start < a.end;
    PLACEHOLDER2 = /SECRETGATE_[0-9a-f]{12,16}/g;
    finding = (text, start, end) => {
      const value = text.slice(start, end);
      let line = 0;
      for (let i = text.indexOf("\n"); i !== -1 && i < start; i = text.indexOf("\n", i + 1)) line++;
      return { ruleId: VERIFIER_RULE_ID, match: value, secret: value, start, end, entropy: shannonEntropy(value), line };
    };
    isHigh = (c) => c >= 55296 && c <= 56319;
    isLow = (c) => c >= 56320 && c <= 57343;
    handledDir = () => join11(defaultVaultHome(), "verifier-batch");
    sessionFile = (session) => {
      if (typeof session !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(session)) return void 0;
      const dir = handledDir();
      const file = join11(dir, session);
      return dirname7(file) === dir && basename6(file) === session ? file : void 0;
    };
    digest = (s) => createHash4("sha256").update(s).digest("hex");
    HANDLED_MAX_AGE_MS = 24 * 60 * 60 * 1e3;
    PRUNE_MAX_ENTRIES = 128;
    RECORD_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}(?:\.\d+\.taken)?$/;
  }
});

// src/verifier/assets.ts
import { createHash as createHash6 } from "crypto";
import { mkdirSync as mkdirSync10, readFileSync as readFileSync12, statSync as statSync5 } from "fs";
import { join as join15 } from "path";
function assetDir() {
  return join15(defaultVaultHome(), "verifier", `${MODEL_NAME}-${MODEL_COMMIT.slice(0, 12)}`);
}
function matchesPin(file, bytes) {
  const pin = pinOf(file);
  return bytes.length === pin.bytes && sha2562(bytes) === pin.sha256;
}
function readAsset(file, dir = assetDir()) {
  const path = join15(dir, file);
  const st = statSync5(path, { throwIfNoEntry: false });
  if (st === void 0 || !st.isFile()) return { state: "missing" };
  if (st.size !== pinOf(file).bytes) return { state: "mismatch" };
  const bytes = readFileSync12(path);
  return matchesPin(file, bytes) ? { bytes } : { state: "mismatch" };
}
function assetStates(dir = assetDir()) {
  return ASSETS.map((pin) => {
    const read = readAsset(pin.file, dir);
    return { pin, state: "bytes" in read ? "verified" : read.state };
  });
}
async function fetchAssets(log, fetcher = globalThis.fetch, dir = assetDir()) {
  mkdirSync10(dir, { recursive: true, mode: 448 });
  const failures = [];
  for (const pin of ASSETS) {
    if ("bytes" in readAsset(pin.file, dir)) {
      log(`${pin.file}: already there, sha256 verified`);
      continue;
    }
    const url = ASSET_BASE_URL + pin.file;
    try {
      const res = await fetcher(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      if (res.url !== void 0 && res.url !== "" && !res.url.startsWith("https://")) throw new Error("redirected off HTTPS");
      const bytes = new Uint8Array(await res.arrayBuffer());
      if (bytes.length !== pin.bytes) throw new Error(`${bytes.length} bytes, expected ${pin.bytes}`);
      const got = sha2562(bytes);
      if (got !== pin.sha256) throw new Error(`sha256 ${got}, expected ${pin.sha256}`);
      writeFileAtomic(join15(dir, pin.file), bytes, 420);
      log(`${pin.file}: downloaded, ${pin.bytes} bytes, sha256 verified`);
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err);
      failures.push(pin.file);
      log(`${pin.file}: REFUSED (${why}) \u2014 nothing written`);
    }
  }
  if (failures.length > 0) throw new Error(`could not fetch and verify ${failures.join(", ")}`);
}
var MODEL_NAME, MODEL_COMMIT, ASSET_BASE_URL, ASSETS, pinOf, sha2562;
var init_assets = __esm({
  "src/verifier/assets.ts"() {
    "use strict";
    init_fs_atomic();
    init_vault();
    MODEL_NAME = "s6-secrets-verify-pico";
    MODEL_COMMIT = "9d44c27848bc13ea6015aab13b019710070737a5";
    ASSET_BASE_URL = `https://huggingface.co/maxgfr/${MODEL_NAME}/resolve/${MODEL_COMMIT}/engine/`;
    ASSETS = [
      {
        file: "sky_web_bg.wasm",
        bytes: 1222078,
        sha256: "2ccf6fe227e9a773a19701283f938bded6258be951d879b684da8f23b4f78311",
        what: "the engine, SIMD128 build"
      },
      {
        file: "sky_web_relaxed_bg.wasm",
        bytes: 1219957,
        sha256: "d09fc19362993dc90c7e3c1f2bfe18147060599397c6ee2a759c9f7d12b86236",
        what: "the engine, relaxed-SIMD build"
      },
      {
        file: "s6-secrets-verify-pico.gguf",
        bytes: 249984,
        sha256: "01e6db3fa71cc2c5563dea222c68e040d3994ee2abbb02b25491a51b8cb54f27",
        what: "the model (ternary, full depth, with its three thresholds)"
      },
      {
        file: "dictionary.txt",
        bytes: 1706770,
        sha256: "83f3f32b0df5fc92418dac25b8d1317ec537c0d4c6405961c9c06f31159c21e9",
        what: "the word list of the model's `word` feature"
      }
    ];
    pinOf = (file) => ASSETS.find((a) => a.file === file);
    sha2562 = (bytes) => createHash6("sha256").update(bytes).digest("hex");
  }
});

// src/verifier/sg-cand-1/allowlist.ts
import { createHash as createHash7 } from "crypto";
function sha2563(value) {
  return createHash7("sha256").update(value).digest("hex");
}
function isAllowedValue2(secret, allowlist) {
  if (!allowlist?.sha256?.length) return false;
  const h = sha2563(secret);
  return allowlist.sha256.includes(h);
}
function isDisabledRule2(ruleId, allowlist) {
  return allowlist?.rules?.includes(ruleId) ?? false;
}
function sequence2(inner, limit) {
  const m = SEQUENCE2.exec(inner);
  if (!m) return void 0;
  const numeric = m[1] !== void 0;
  const from = numeric ? Number(m[1]) : m[3].charCodeAt(0);
  const to = numeric ? Number(m[2]) : m[4].charCodeAt(0);
  const step = Math.abs(Number(m[5] ?? 1)) || 1;
  const dir = from <= to ? 1 : -1;
  const out = [];
  for (let v = from; dir > 0 ? v <= to : v >= to; v += dir * step) {
    out.push(numeric ? String(v) : String.fromCharCode(v));
    if (out.length > limit) break;
  }
  return out;
}
function expandBraces2(text, opts = {}) {
  const limit = opts.limit ?? 64;
  const open = text.indexOf("{");
  if (open === -1) return [text];
  let depth = 0;
  const commas = [];
  let close = -1;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === "{") depth++;
    else if (c === "}" && --depth === 0) {
      close = i;
      break;
    } else if (c === "," && depth === 1) commas.push(i);
  }
  if (close === -1) return [text];
  const head = text.slice(0, open);
  const tail = text.slice(close + 1);
  let alternatives;
  if (commas.length > 0) {
    const bounds = [open, ...commas, close];
    alternatives = bounds.slice(0, -1).map((b, k) => text.slice(b + 1, bounds[k + 1]));
  } else {
    const seq = opts.sequences ? sequence2(text.slice(open + 1, close), limit) : void 0;
    if (!seq) return expandBraces2(tail, opts).map((t) => text.slice(0, close + 1) + t);
    alternatives = seq;
  }
  const out = [];
  for (const alt of alternatives) {
    for (const t of expandBraces2(`${head}${alt}${tail}`, opts)) {
      out.push(t);
      if (out.length > limit) return out;
    }
  }
  return out;
}
function tokenizeGlob2(glob) {
  const tokens = [];
  for (let i = 0; i < glob.length; ) {
    const c = glob[i];
    if (c === "*" && glob[i + 1] === "*") {
      if (glob[i + 2] === "/") {
        tokens.push({ t: "segments" });
        i += 3;
      } else {
        tokens.push({ t: "any" });
        i += 2;
      }
    } else if (c === "*") {
      tokens.push({ t: "star" });
      i++;
    } else if (c === "?") {
      tokens.push({ t: "one" });
      i++;
    } else {
      tokens.push({ t: "lit", c });
      i++;
    }
  }
  return tokens;
}
function matchTokens2(tokens, path) {
  const n = path.length;
  let next = new Uint8Array(n + 2);
  let cur = new Uint8Array(n + 2);
  next[n] = 1;
  for (let i = tokens.length - 1; i >= 0; i--) {
    const tok = tokens[i];
    cur.fill(0);
    let slashAhead = 0;
    for (let j = n; j >= 0; j--) {
      const ch = path[j];
      switch (tok.t) {
        case "lit":
          cur[j] = j < n && ch === tok.c ? next[j + 1] : 0;
          break;
        case "one":
          cur[j] = j < n && ch !== "/" ? next[j + 1] : 0;
          break;
        case "star":
          cur[j] = next[j] || (j < n && ch !== "/" ? cur[j + 1] : 0);
          break;
        case "any":
          cur[j] = next[j] || (j < n ? cur[j + 1] : 0);
          break;
        case "segments":
          if (j < n && ch === "/" && next[j + 1]) slashAhead = 1;
          cur[j] = next[j] || slashAhead;
          break;
      }
    }
    [next, cur] = [cur, next];
  }
  return next[0] === 1;
}
function pathMatchesGlob2(path, glob, caseInsensitive = false) {
  const key = `${caseInsensitive ? "i" : "s"}${glob}`;
  let alternatives = GLOB_CACHE2.get(key);
  if (!alternatives) {
    const expanded = expandBraces2(caseInsensitive ? glob.toLowerCase() : glob).slice(0, 64).flatMap((g) => g.endsWith("/**") ? [g, g.slice(0, -3)] : [g]);
    alternatives = expanded.map(tokenizeGlob2);
    if (GLOB_CACHE2.size > 512) GLOB_CACHE2.clear();
    GLOB_CACHE2.set(key, alternatives);
  }
  const subject = caseInsensitive ? path.toLowerCase() : path;
  return alternatives.some((tokens) => matchTokens2(tokens, subject));
}
function isAllowedPath2(path, allowlist) {
  if (!path || !allowlist?.paths?.length) return false;
  return allowlist.paths.some((g) => pathMatchesGlob2(path, g));
}
var SEQUENCE2, GLOB_CACHE2;
var init_allowlist2 = __esm({
  "src/verifier/sg-cand-1/allowlist.ts"() {
    "use strict";
    SEQUENCE2 = /^(?:(-?\d+)\.\.(-?\d+)|([A-Za-z])\.\.([A-Za-z]))(?:\.\.(-?\d+))?$/;
    GLOB_CACHE2 = /* @__PURE__ */ new Map();
  }
});

// src/verifier/sg-cand-1/entropy.ts
function shannonEntropy2(s) {
  if (s.length === 0) return 0;
  const freq = /* @__PURE__ */ new Map();
  for (const ch of s) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = s.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
var init_entropy2 = __esm({
  "src/verifier/sg-cand-1/entropy.ts"() {
    "use strict";
  }
});

// src/verifier/sg-cand-1/luhn.ts
function luhnValid2(input, options = {}) {
  const s = options.stripSeparators ? input.replace(/[ -]/g, "") : input;
  if (s.length === 0 || !/^\d+$/.test(s)) return false;
  let sum = 0;
  let double = false;
  for (let i = s.length - 1; i >= 0; i--) {
    let digit = s.charCodeAt(i) - 48;
    if (double) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    double = !double;
  }
  return sum % 10 === 0;
}
var init_luhn = __esm({
  "src/verifier/sg-cand-1/luhn.ts"() {
    "use strict";
  }
});

// src/verifier/sg-cand-1/pragma.ts
function pragmaAllowedLines2(text) {
  const allowed = /* @__PURE__ */ new Set();
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (NEXT_LINE2.test(line)) {
      allowed.add(i + 1);
    } else if (SAME_LINE2.test(line)) {
      allowed.add(i);
    }
  }
  return allowed;
}
var SAME_LINE2, NEXT_LINE2;
var init_pragma = __esm({
  "src/verifier/sg-cand-1/pragma.ts"() {
    "use strict";
    SAME_LINE2 = /pragma:\s*allowlist\s+secret|gitleaks:allow/;
    NEXT_LINE2 = /pragma:\s*allowlist\s+nextline\s+secret/;
  }
});

// src/verifier/sg-cand-1/rules.gen.ts
var RULES2, PATH_RULES2, GLOBAL_ALLOWLIST2;
var init_rules_gen = __esm({
  "src/verifier/sg-cand-1/rules.gen.ts"() {
    "use strict";
    RULES2 = [
      {
        "id": "1password-secret-key",
        "regex": {
          "source": "\\bA3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\\b",
          "flags": ""
        },
        "keywords": [
          "a3-"
        ],
        "entropy": 3.8
      },
      {
        "id": "1password-service-account-token",
        "regex": {
          "source": "ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}",
          "flags": ""
        },
        "keywords": [
          "ops_"
        ],
        "entropy": 4
      },
      {
        "id": "adafruit-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:adafruit)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "adafruit"
        ]
      },
      {
        "id": "adobe-client-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:adobe)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "adobe"
        ],
        "entropy": 2
      },
      {
        "id": "adobe-client-secret",
        "regex": {
          "source": `\\b(p8e-[a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "p8e-"
        ],
        "entropy": 2
      },
      {
        "id": "age-secret-key",
        "regex": {
          "source": "AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}",
          "flags": ""
        },
        "keywords": [
          "age-secret-key-1"
        ]
      },
      {
        "id": "airtable-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:airtable)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{17})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "airtable"
        ]
      },
      {
        "id": "airtable-personnal-access-token",
        "regex": {
          "source": "\\b(pat[[:alnum:]]{14}\\.[a-f0-9]{64})\\b",
          "flags": ""
        },
        "keywords": [
          "airtable"
        ]
      },
      {
        "id": "algolia-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:algolia)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "algolia"
        ]
      },
      {
        "id": "alibaba-access-key-id",
        "regex": {
          "source": `\\b(LTAI[a-z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "ltai"
        ],
        "entropy": 2
      },
      {
        "id": "alibaba-secret-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:alibaba)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{30})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "alibaba"
        ],
        "entropy": 2
      },
      {
        "id": "anthropic-admin-api-key",
        "regex": {
          "source": `\\b(sk-ant-admin01-[a-zA-Z0-9_\\-]{93}AA)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "sk-ant-admin01"
        ]
      },
      {
        "id": "anthropic-api-key",
        "regex": {
          "source": `\\b(sk-ant-api03-[a-zA-Z0-9_\\-]{93}AA)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "sk-ant-api03"
        ]
      },
      {
        "id": "artifactory-api-key",
        "regex": {
          "source": "\\bAKCp[A-Za-z0-9]{69}\\b",
          "flags": ""
        },
        "keywords": [
          "akcp"
        ],
        "entropy": 4.5
      },
      {
        "id": "artifactory-reference-token",
        "regex": {
          "source": "\\bcmVmd[A-Za-z0-9]{59}\\b",
          "flags": ""
        },
        "keywords": [
          "cmvmd"
        ],
        "entropy": 4.5
      },
      {
        "id": "asana-client-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:asana)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "asana"
        ]
      },
      {
        "id": "asana-client-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:asana)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "asana"
        ]
      },
      {
        "id": "atlassian-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:(?:ATLASSIAN|[Aa]tlassian)|(?:CONFLUENCE|[Cc]onfluence)|(?:JIRA|[Jj]ira))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{20}[a-f0-9]{4})(?:[\\x60'"\\s;]|\\\\[nr]|$)|\\b(ATATT3[A-Za-z0-9_\\-=]{186})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "atlassian",
          "confluence",
          "jira",
          "atatt3"
        ],
        "entropy": 3.5
      },
      {
        "id": "authress-service-client-access-key",
        "regex": {
          "source": `\\b((?:sc|ext|scauth|authress)_[a-z0-9]{5,30}\\.[a-z0-9]{4,6}\\.(?:acc)[_-][a-z0-9-]{10,32}\\.[a-z0-9+/_=-]{30,120})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sc_",
          "ext_",
          "scauth_",
          "authress_"
        ],
        "entropy": 2
      },
      {
        "id": "aws-access-token",
        "regex": {
          "source": "\\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\\b",
          "flags": ""
        },
        "keywords": [
          "a3t",
          "akia",
          "asia",
          "abia",
          "acca"
        ],
        "entropy": 3,
        "allowlists": [
          {
            "regexes": [
              {
                "source": ".+EXAMPLE$",
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "aws-amazon-bedrock-api-key-long-lived",
        "regex": {
          "source": `\\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "absk"
        ],
        "entropy": 3
      },
      {
        "id": "aws-amazon-bedrock-api-key-short-lived",
        "regex": {
          "source": "bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t",
          "flags": ""
        },
        "keywords": [
          "bedrock-api-key-"
        ],
        "entropy": 3
      },
      {
        "id": "azure-ad-client-secret",
        "regex": {
          "source": `(?:^|[\\\\'"\\x60\\s>=:(,)])([a-zA-Z0-9_~.]{3}\\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\\\'"\\x60\\s<),])`,
          "flags": ""
        },
        "keywords": [
          "q~"
        ],
        "entropy": 3
      },
      {
        "id": "beamer-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:beamer)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(b_[a-z0-9=_\\-]{44})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "beamer"
        ]
      },
      {
        "id": "bitbucket-client-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:bitbucket)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "bitbucket"
        ]
      },
      {
        "id": "bitbucket-client-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:bitbucket)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "bitbucket"
        ]
      },
      {
        "id": "bittrex-access-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:bittrex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "bittrex"
        ]
      },
      {
        "id": "bittrex-secret-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:bittrex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "bittrex"
        ]
      },
      {
        "id": "cisco-meraki-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:(?:[Mm]eraki|MERAKI))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "meraki"
        ],
        "entropy": 3
      },
      {
        "id": "clickhouse-cloud-api-secret-key",
        "regex": {
          "source": "\\b(4b1d[A-Za-z0-9]{38})\\b",
          "flags": ""
        },
        "keywords": [
          "4b1d"
        ],
        "entropy": 3
      },
      {
        "id": "clojars-api-token",
        "regex": {
          "source": "CLOJARS_[a-z0-9]{60}",
          "flags": "i"
        },
        "keywords": [
          "clojars_"
        ],
        "entropy": 2
      },
      {
        "id": "cloudflare-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:cloudflare)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "cloudflare"
        ],
        "entropy": 2
      },
      {
        "id": "cloudflare-global-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:cloudflare)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{37})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "cloudflare"
        ],
        "entropy": 2
      },
      {
        "id": "cloudflare-origin-ca-key",
        "regex": {
          "source": `\\b(v1\\.0-[a-f0-9]{24}-[a-f0-9]{146})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "cloudflare",
          "v1.0-"
        ],
        "entropy": 2
      },
      {
        "id": "codecov-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:codecov)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "codecov"
        ]
      },
      {
        "id": "cohere-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:cohere|CO_API_KEY)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-zA-Z0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "cohere",
          "co_api_key"
        ],
        "entropy": 4
      },
      {
        "id": "coinbase-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:coinbase)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "coinbase"
        ]
      },
      {
        "id": "confluent-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:confluent)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "confluent"
        ]
      },
      {
        "id": "confluent-secret-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:confluent)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "confluent"
        ]
      },
      {
        "id": "contentful-delivery-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:contentful)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{43})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "contentful"
        ]
      },
      {
        "id": "curl-auth-header",
        "regex": {
          "source": `\\bcurl\\b(?:.*?|.*?(?:[\\r\\n]{1,2}.*?){1,5})[ \\t\\n\\r](?:-H|--header)(?:=|[ \\t]{0,5})(?:"(?:Authorization:[ \\t]{0,5}(?:Basic[ \\t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \\t]([\\w=~@.+/-]{8,})|([\\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \\t]{0,5}([\\w=~@.+/-]{8,}))"|'(?:Authorization:[ \\t]{0,5}(?:Basic[ \\t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \\t]([\\w=~@.+/-]{8,})|([\\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \\t]{0,5}([\\w=~@.+/-]{8,}))')(?:\\B|\\s|$)`,
          "flags": "i"
        },
        "keywords": [
          "curl"
        ],
        "entropy": 2.75
      },
      {
        "id": "curl-auth-user",
        "regex": {
          "source": `\\bcurl\\b(?:.*|.*(?:[\\r\\n]{1,2}.*){1,5})[ \\t\\n\\r](?:-u|--user)(?:=|[ \\t]{0,5})("(:[^"]{3,}|[^:"]{3,}:|[^:"]{3,}:[^"]{3,})"|'([^:']{3,}:[^']{3,})'|((?:"[^"]{3,}"|'[^']{3,}'|[\\w$@.-]+):(?:"[^"]{3,}"|'[^']{3,}'|[\\w\${}@.-]+)))(?:\\s|$)`,
          "flags": ""
        },
        "keywords": [
          "curl"
        ],
        "entropy": 2,
        "allowlists": [
          {
            "regexes": [
              {
                "source": "[^:]+:(?:change(?:it|me)|pass(?:word)?|pwd|test|token|\\*+|x+)",
                "flags": ""
              },
              {
                "source": `['"]?<[^>]+>['"]?:['"]?<[^>]+>|<[^:]+:[^>]+>['"]?`,
                "flags": ""
              },
              {
                "source": "[^:]+:\\[[^]]+]",
                "flags": ""
              },
              {
                "source": `['"]?[^:]+['"]?:['"]?\\$(?:\\d|\\w+|\\{(?:\\d|\\w+)})['"]?`,
                "flags": ""
              },
              {
                "source": "\\$\\([^)]+\\):\\$\\([^)]+\\)",
                "flags": ""
              },
              {
                "source": `['"]?\\$?{{[^}]+}}['"]?:['"]?\\$?{{[^}]+}}['"]?`,
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "databricks-api-token",
        "regex": {
          "source": `\\b(dapi[a-f0-9]{32}(?:-\\d)?)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "dapi"
        ],
        "entropy": 3
      },
      {
        "id": "datadog-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:datadog)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "datadog"
        ]
      },
      {
        "id": "defined-networking-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:dnkey)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(dnkey-[a-z0-9=_\\-]{26}-[a-z0-9=_\\-]{52})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "dnkey"
        ]
      },
      {
        "id": "digitalocean-access-token",
        "regex": {
          "source": `\\b(doo_v1_[a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "doo_v1_"
        ],
        "entropy": 3
      },
      {
        "id": "digitalocean-pat",
        "regex": {
          "source": `\\b(dop_v1_[a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "dop_v1_"
        ],
        "entropy": 3
      },
      {
        "id": "digitalocean-refresh-token",
        "regex": {
          "source": `\\b(dor_v1_[a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "dor_v1_"
        ]
      },
      {
        "id": "discord-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:discord)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "discord"
        ]
      },
      {
        "id": "discord-client-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:discord)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9]{18})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "discord"
        ],
        "entropy": 2
      },
      {
        "id": "discord-client-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:discord)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "discord"
        ],
        "entropy": 2
      },
      {
        "id": "doppler-api-token",
        "regex": {
          "source": "dp\\.pt\\.[a-z0-9]{43}",
          "flags": "i"
        },
        "keywords": [
          "dp.pt."
        ],
        "entropy": 2
      },
      {
        "id": "droneci-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:droneci)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "droneci"
        ]
      },
      {
        "id": "dropbox-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{15})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "dropbox"
        ]
      },
      {
        "id": "dropbox-long-lived-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\\-_=]{43})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "dropbox"
        ]
      },
      {
        "id": "dropbox-short-lived-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(sl\\.[a-z0-9\\-=_]{135})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "dropbox"
        ]
      },
      {
        "id": "duffel-api-token",
        "regex": {
          "source": "duffel_(?:test|live)_[a-z0-9_\\-=]{43}",
          "flags": "i"
        },
        "keywords": [
          "duffel_"
        ],
        "entropy": 2
      },
      {
        "id": "dynatrace-api-token",
        "regex": {
          "source": "dt0c01\\.[a-z0-9]{24}\\.[a-z0-9]{64}",
          "flags": "i"
        },
        "keywords": [
          "dt0c01."
        ],
        "entropy": 4
      },
      {
        "id": "easypost-api-token",
        "regex": {
          "source": "\\bEZAK[a-z0-9]{54}\\b",
          "flags": "i"
        },
        "keywords": [
          "ezak"
        ],
        "entropy": 2
      },
      {
        "id": "easypost-test-api-token",
        "regex": {
          "source": "\\bEZTK[a-z0-9]{54}\\b",
          "flags": "i"
        },
        "keywords": [
          "eztk"
        ],
        "entropy": 2
      },
      {
        "id": "etsy-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:(?:ETSY|[Ee]tsy))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{24})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "etsy"
        ],
        "entropy": 3
      },
      {
        "id": "facebook-access-token",
        "regex": {
          "source": `\\b(\\d{15,16}(\\||%)[0-9a-z\\-_]{27,40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "facebook"
        ],
        "entropy": 3
      },
      {
        "id": "facebook-page-access-token",
        "regex": {
          "source": `\\b(EAA[MC][a-z0-9]{100,})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "eaam",
          "eaac"
        ],
        "entropy": 4
      },
      {
        "id": "facebook-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:facebook)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "facebook"
        ],
        "entropy": 3
      },
      {
        "id": "fastly-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:fastly)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "fastly"
        ]
      },
      {
        "id": "finicity-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:finicity)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "finicity"
        ]
      },
      {
        "id": "finicity-client-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:finicity)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "finicity"
        ]
      },
      {
        "id": "finnhub-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:finnhub)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "finnhub"
        ]
      },
      {
        "id": "flickr-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:flickr)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "flickr"
        ]
      },
      {
        "id": "flutterwave-encryption-key",
        "regex": {
          "source": "FLWSECK_TEST-[a-h0-9]{12}",
          "flags": "i"
        },
        "keywords": [
          "flwseck_test"
        ],
        "entropy": 2
      },
      {
        "id": "flutterwave-public-key",
        "regex": {
          "source": "FLWPUBK_TEST-[a-h0-9]{32}-X",
          "flags": "i"
        },
        "keywords": [
          "flwpubk_test"
        ],
        "entropy": 2
      },
      {
        "id": "flutterwave-secret-key",
        "regex": {
          "source": "FLWSECK_TEST-[a-h0-9]{32}-X",
          "flags": "i"
        },
        "keywords": [
          "flwseck_test"
        ],
        "entropy": 2
      },
      {
        "id": "flyio-access-token",
        "regex": {
          "source": `\\b((?:fo1_[\\w-]{43}|fm1[ar]_[a-zA-Z0-9+\\/]{100,}={0,3}|fm2_[a-zA-Z0-9+\\/]{100,}={0,3}))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "fo1_",
          "fm1",
          "fm2_"
        ],
        "entropy": 4
      },
      {
        "id": "frameio-api-token",
        "regex": {
          "source": "fio-u-[a-z0-9\\-_=]{64}",
          "flags": "i"
        },
        "keywords": [
          "fio-u-"
        ]
      },
      {
        "id": "freemius-secret-key",
        "regex": {
          "source": `["']secret_key["']\\s*=>\\s*["'](sk_[\\S]{29})["']`,
          "flags": "i"
        },
        "keywords": [
          "secret_key"
        ],
        "scopePath": {
          "source": "\\.php$",
          "flags": "i"
        }
      },
      {
        "id": "freshbooks-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:freshbooks)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "freshbooks"
        ]
      },
      {
        "id": "gcp-api-key",
        "regex": {
          "source": `\\b(AIza[\\w-]{35})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "aiza"
        ],
        "entropy": 4,
        "allowlists": [
          {
            "regexes": [
              {
                "source": "AIzaSyabcdefghijklmnopqrstuvwxyz1234567",
                "flags": ""
              },
              {
                "source": "AIzaSyAnLA7NfeLquW1tJFpx_eQCxoX-oo6YyIs",
                "flags": ""
              },
              {
                "source": "AIzaSyCkEhVjf3pduRDt6d1yKOMitrUEke8agEM",
                "flags": ""
              },
              {
                "source": "AIzaSyDMAScliyLx7F0NPDEJi1QmyCgHIAODrlU",
                "flags": ""
              },
              {
                "source": "AIzaSyD3asb-2pEZVqMkmL6M9N6nHZRR_znhrh0",
                "flags": ""
              },
              {
                "source": "AIzayDNSXIbFmlXbIE6mCzDLQAqITYefhixbX4A",
                "flags": ""
              },
              {
                "source": "AIzaSyAdOS2zB6NCsk1pCdZ4-P6GBdi_UUPwX7c",
                "flags": ""
              },
              {
                "source": "AIzaSyASWm6HmTMdYWpgMnjRBjxcQ9CKctWmLd4",
                "flags": ""
              },
              {
                "source": "AIzaSyANUvH9H9BsUccjsu2pCmEkOPjjaXeDQgY",
                "flags": ""
              },
              {
                "source": "AIzaSyA5_iVawFQ8ABuTZNUdcwERLJv_a_p4wtM",
                "flags": ""
              },
              {
                "source": "AIzaSyA4UrcGxgwQFTfaI3no3t7Lt1sjmdnP5sQ",
                "flags": ""
              },
              {
                "source": "AIzaSyDSb51JiIcB6OJpwwMicseKRhhrOq1cS7g",
                "flags": ""
              },
              {
                "source": "AIzaSyBF2RrAIm4a0mO64EShQfqfd2AFnzAvvuU",
                "flags": ""
              },
              {
                "source": "AIzaSyBcE-OOIbhjyR83gm4r2MFCu4MJmprNXsw",
                "flags": ""
              },
              {
                "source": "AIzaSyB8qGxt4ec15vitgn44duC5ucxaOi4FmqE",
                "flags": ""
              },
              {
                "source": "AIzaSyA8vmApnrHNFE0bApF4hoZ11srVL_n0nvY",
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "generic-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:access|auth|(?:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([\\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "access",
          "api",
          "auth",
          "key",
          "credential",
          "creds",
          "passwd",
          "password",
          "secret",
          "token"
        ],
        "entropy": 3.5,
        "allowlists": [
          {
            "regexes": [
              {
                "source": "^[a-zA-Z_.-]+$",
                "flags": ""
              }
            ]
          },
          {
            "regexTarget": "match",
            "regexes": [
              {
                "source": "(?:access(?:ibility|or)|access[_.-]?id|random[_.-]?access|api[_.-]?(?:id|name|version)|rapid|capital|[a-z0-9-]*?api[a-z0-9-]*?:jar:|author|X-MS-Exchange-Organization-Auth|Authentication-Results|(?:credentials?[_.-]?id|withCredentials)|(?:bucket|foreign|hot|idx|natural|primary|pub(?:lic)?|schema|sequence)[_.-]?key|(?:turkey)|key[_.-]?(?:alias|board|code|frame|id|length|mesh|name|pair|press(?:ed)?|ring|selector|signature|size|stone|storetype|word|up|down|left|right)|key[_.-]?vault[_.-]?(?:id|name)|keyVaultToStoreSecrets|key(?:store|tab)[_.-]?(?:file|path)|issuerkeyhash|(?:[DdMm]onkey|[DM]ONKEY)|keying|(?:secret)[_.-]?(?:length|name|size)|UserSecretsId|(?:csrf)[_.-]?token|(?:io\\.jsonwebtoken[ \\t]?:[ \\t]?[\\w-]+)|(?:api|credentials|token)[_.-]?(?:endpoint|ur[il])|public[_.-]?token|(?:key|token)[_.-]?file|(?:(?:[A-Z_]+=\\n[A-Z_]+=|[a-z_]+=\\n[a-z_]+=)(?:\\n|$))|(?:(?:[A-Z.]+=\\n[A-Z.]+=|[a-z.]+=\\n[a-z.]+=)(?:\\n|$)))",
                "flags": "i"
              }
            ],
            "stopwords": [
              "000000",
              "6fe4476ee5a1832882e326b506d14126",
              "_ec2_",
              "aaaaaa",
              "about",
              "abstract",
              "academy",
              "acces",
              "account",
              "act-",
              "act.",
              "act_",
              "action",
              "active",
              "actively",
              "activity",
              "adapter",
              "add-",
              "add-on",
              "add.",
              "add_",
              "addon",
              "addres",
              "admin",
              "adobe",
              "advanced",
              "adventure",
              "agent",
              "agile",
              "air-",
              "air.",
              "air_",
              "ajax",
              "akka",
              "alert",
              "alfred",
              "algorithm",
              "all-",
              "all.",
              "all_",
              "alloy",
              "alpha",
              "amazon",
              "amqp",
              "analysi",
              "analytic",
              "analyzer",
              "android",
              "angular",
              "angularj",
              "animate",
              "animation",
              "another",
              "ansible",
              "answer",
              "ant-",
              "ant.",
              "ant_",
              "any-",
              "any.",
              "any_",
              "apache",
              "app-",
              "app.",
              "app_",
              "apple",
              "arch",
              "archive",
              "archived",
              "arduino",
              "array",
              "art-",
              "art.",
              "art_",
              "article",
              "asp-",
              "asp.",
              "asp_",
              "asset",
              "async",
              "atom",
              "attention",
              "audio",
              "audit",
              "aura",
              "auth",
              "author",
              "authorize",
              "auto",
              "automated",
              "automatic",
              "awesome",
              "aws_",
              "azure",
              "back",
              "backbone",
              "backend",
              "backup",
              "bar-",
              "bar.",
              "bar_",
              "base",
              "based",
              "bash",
              "basic",
              "batch",
              "been",
              "beer",
              "behavior",
              "being",
              "benchmark",
              "best",
              "beta",
              "better",
              "big-",
              "big.",
              "big_",
              "binary",
              "binding",
              "bit-",
              "bit.",
              "bit_",
              "bitcoin",
              "block",
              "blog",
              "board",
              "book",
              "bookmark",
              "boost",
              "boot",
              "bootstrap",
              "bosh",
              "bot-",
              "bot.",
              "bot_",
              "bower",
              "box-",
              "box.",
              "box_",
              "boxen",
              "bracket",
              "branch",
              "bridge",
              "browser",
              "brunch",
              "buffer",
              "bug-",
              "bug.",
              "bug_",
              "build",
              "builder",
              "building",
              "buildout",
              "buildpack",
              "built",
              "bundle",
              "busines",
              "but-",
              "but.",
              "but_",
              "button",
              "cache",
              "caching",
              "cakephp",
              "calendar",
              "call",
              "camera",
              "campfire",
              "can-",
              "can.",
              "can_",
              "canva",
              "captcha",
              "capture",
              "card",
              "carousel",
              "case",
              "cassandra",
              "cat-",
              "cat.",
              "cat_",
              "category",
              "center",
              "cento",
              "challenge",
              "change",
              "changelog",
              "channel",
              "chart",
              "chat",
              "cheat",
              "check",
              "checker",
              "chef",
              "ches",
              "chinese",
              "chosen",
              "chrome",
              "ckeditor",
              "clas",
              "classe",
              "classic",
              "clean",
              "cli-",
              "cli.",
              "cli_",
              "client",
              "clojure",
              "clone",
              "closure",
              "cloud",
              "club",
              "cluster",
              "cms-",
              "cms_",
              "coco",
              "code",
              "coding",
              "coffee",
              "color",
              "combination",
              "combo",
              "command",
              "commander",
              "comment",
              "commit",
              "common",
              "community",
              "compas",
              "compiler",
              "complete",
              "component",
              "composer",
              "computer",
              "computing",
              "con-",
              "con.",
              "con_",
              "concept",
              "conf",
              "config",
              "connect",
              "connector",
              "console",
              "contact",
              "container",
              "contao",
              "content",
              "contest",
              "context",
              "control",
              "convert",
              "converter",
              "conway'",
              "cookbook",
              "cookie",
              "cool",
              "copy",
              "cordova",
              "core",
              "couchbase",
              "couchdb",
              "countdown",
              "counter",
              "course",
              "craft",
              "crawler",
              "create",
              "creating",
              "creator",
              "credential",
              "crm-",
              "crm.",
              "crm_",
              "cros",
              "crud",
              "csv-",
              "csv.",
              "csv_",
              "cube",
              "cucumber",
              "cuda",
              "current",
              "currently",
              "custom",
              "daemon",
              "dark",
              "dart",
              "dash",
              "dashboard",
              "data",
              "database",
              "date",
              "day-",
              "day.",
              "day_",
              "dead",
              "debian",
              "debug",
              "debugger",
              "deck",
              "define",
              "del-",
              "del.",
              "del_",
              "delete",
              "demo",
              "deploy",
              "design",
              "designer",
              "desktop",
              "detection",
              "detector",
              "dev-",
              "dev.",
              "dev_",
              "develop",
              "developer",
              "device",
              "devise",
              "diff",
              "digital",
              "directive",
              "directory",
              "discovery",
              "display",
              "django",
              "dns-",
              "dns_",
              "doc-",
              "doc.",
              "doc_",
              "docker",
              "docpad",
              "doctrine",
              "document",
              "doe-",
              "doe.",
              "doe_",
              "dojo",
              "dom-",
              "dom.",
              "dom_",
              "domain",
              "don't",
              "done",
              "dot-",
              "dot.",
              "dot_",
              "dotfile",
              "download",
              "draft",
              "drag",
              "drill",
              "drive",
              "driven",
              "driver",
              "drop",
              "dropbox",
              "drupal",
              "dsl-",
              "dsl.",
              "dsl_",
              "dynamic",
              "easy",
              "ecdsa",
              "eclipse",
              "edit",
              "editing",
              "edition",
              "editor",
              "element",
              "emac",
              "email",
              "embed",
              "embedded",
              "ember",
              "emitter",
              "emulator",
              "encoding",
              "endpoint",
              "engine",
              "english",
              "enhanced",
              "entity",
              "entry",
              "env_",
              "episode",
              "erlang",
              "error",
              "espresso",
              "event",
              "evented",
              "example",
              "exchange",
              "exercise",
              "experiment",
              "expire",
              "exploit",
              "explorer",
              "export",
              "exporter",
              "expres",
              "ext-",
              "ext.",
              "ext_",
              "extended",
              "extension",
              "external",
              "extra",
              "extractor",
              "fabric",
              "facebook",
              "factory",
              "fake",
              "fast",
              "feature",
              "feed",
              "fewfwef",
              "ffmpeg",
              "field",
              "file",
              "filter",
              "find",
              "finder",
              "firefox",
              "firmware",
              "first",
              "fish",
              "fix-",
              "fix_",
              "flash",
              "flask",
              "flat",
              "flex",
              "flexible",
              "flickr",
              "flow",
              "fluent",
              "fluentd",
              "fluid",
              "folder",
              "font",
              "force",
              "foreman",
              "fork",
              "form",
              "format",
              "formatter",
              "forum",
              "foundry",
              "framework",
              "free",
              "friend",
              "friendly",
              "front-end",
              "frontend",
              "ftp-",
              "ftp.",
              "ftp_",
              "fuel",
              "full",
              "fun-",
              "fun.",
              "fun_",
              "func",
              "future",
              "gaia",
              "gallery",
              "game",
              "gateway",
              "gem-",
              "gem.",
              "gem_",
              "gen-",
              "gen.",
              "gen_",
              "general",
              "generator",
              "generic",
              "genetic",
              "get-",
              "get.",
              "get_",
              "getenv",
              "getting",
              "ghost",
              "gist",
              "git-",
              "git.",
              "git_",
              "github",
              "gitignore",
              "gitlab",
              "glas",
              "gmail",
              "gnome",
              "gnu-",
              "gnu.",
              "gnu_",
              "goal",
              "golang",
              "gollum",
              "good",
              "google",
              "gpu-",
              "gpu.",
              "gpu_",
              "gradle",
              "grail",
              "graph",
              "graphic",
              "great",
              "grid",
              "groovy",
              "group",
              "grunt",
              "guard",
              "gui-",
              "gui.",
              "gui_",
              "guide",
              "guideline",
              "gulp",
              "gwt-",
              "gwt.",
              "gwt_",
              "hack",
              "hackathon",
              "hacker",
              "hacking",
              "hadoop",
              "haml",
              "handler",
              "hardware",
              "has-",
              "has_",
              "hash",
              "haskell",
              "have",
              "haxe",
              "hello",
              "help",
              "helper",
              "here",
              "hero",
              "heroku",
              "high",
              "hipchat",
              "history",
              "home",
              "homebrew",
              "homepage",
              "hook",
              "host",
              "hosting",
              "hot-",
              "hot.",
              "hot_",
              "house",
              "how-",
              "how.",
              "how_",
              "html",
              "http",
              "hub-",
              "hub.",
              "hub_",
              "hubot",
              "human",
              "icon",
              "ide-",
              "ide.",
              "ide_",
              "idea",
              "identity",
              "idiomatic",
              "image",
              "impact",
              "import",
              "important",
              "importer",
              "impres",
              "index",
              "infinite",
              "info",
              "injection",
              "inline",
              "input",
              "inside",
              "inspector",
              "instagram",
              "install",
              "installer",
              "instant",
              "intellij",
              "interface",
              "internet",
              "interview",
              "into",
              "intro",
              "ionic",
              "iphone",
              "ipython",
              "irc-",
              "irc_",
              "iso-",
              "iso.",
              "iso_",
              "issue",
              "jade",
              "jasmine",
              "java",
              "jbos",
              "jekyll",
              "jenkin",
              "jetbrains",
              "job-",
              "job.",
              "job_",
              "joomla",
              "jpa-",
              "jpa.",
              "jpa_",
              "jquery",
              "json",
              "just",
              "kafka",
              "karma",
              "kata",
              "kernel",
              "keyboard",
              "kindle",
              "kit-",
              "kit.",
              "kit_",
              "kitchen",
              "knife",
              "koan",
              "kohana",
              "lab-",
              "lab.",
              "lab_",
              "lambda",
              "lamp",
              "language",
              "laravel",
              "last",
              "latest",
              "latex",
              "launcher",
              "layer",
              "layout",
              "lazy",
              "ldap",
              "leaflet",
              "league",
              "learn",
              "learning",
              "led-",
              "led.",
              "led_",
              "leetcode",
              "les-",
              "les.",
              "les_",
              "level",
              "leveldb",
              "lib-",
              "lib.",
              "lib_",
              "librarie",
              "library",
              "license",
              "life",
              "liferay",
              "light",
              "lightbox",
              "like",
              "line",
              "link",
              "linked",
              "linkedin",
              "linux",
              "lisp",
              "list",
              "lite",
              "little",
              "load",
              "loader",
              "local",
              "location",
              "lock",
              "log-",
              "log.",
              "log_",
              "logger",
              "logging",
              "logic",
              "login",
              "logstash",
              "longer",
              "look",
              "love",
              "lua-",
              "lua.",
              "lua_",
              "mac-",
              "mac.",
              "mac_",
              "machine",
              "made",
              "magento",
              "magic",
              "mail",
              "make",
              "maker",
              "making",
              "man-",
              "man.",
              "man_",
              "manage",
              "manager",
              "manifest",
              "manual",
              "map-",
              "map.",
              "map_",
              "mapper",
              "mapping",
              "markdown",
              "markup",
              "master",
              "math",
              "matrix",
              "maven",
              "md5",
              "mean",
              "media",
              "mediawiki",
              "meetup",
              "memcached",
              "memory",
              "menu",
              "merchant",
              "message",
              "messaging",
              "meta",
              "metadata",
              "meteor",
              "method",
              "metric",
              "micro",
              "middleman",
              "migration",
              "minecraft",
              "miner",
              "mini",
              "minimal",
              "mirror",
              "mit-",
              "mit.",
              "mit_",
              "mobile",
              "mocha",
              "mock",
              "mod-",
              "mod.",
              "mod_",
              "mode",
              "model",
              "modern",
              "modular",
              "module",
              "modx",
              "money",
              "mongo",
              "mongodb",
              "mongoid",
              "mongoose",
              "monitor",
              "monkey",
              "more",
              "motion",
              "moved",
              "movie",
              "mozilla",
              "mqtt",
              "mule",
              "multi",
              "multiple",
              "music",
              "mustache",
              "mvc-",
              "mvc.",
              "mvc_",
              "mysql",
              "nagio",
              "name",
              "native",
              "need",
              "neo-",
              "neo.",
              "neo_",
              "nest",
              "nested",
              "net-",
              "net.",
              "net_",
              "nette",
              "network",
              "new-",
              "new.",
              "new_",
              "next",
              "nginx",
              "ninja",
              "nlp-",
              "nlp.",
              "nlp_",
              "node",
              "nodej",
              "nosql",
              "not-",
              "not.",
              "not_",
              "note",
              "notebook",
              "notepad",
              "notice",
              "notifier",
              "now-",
              "now.",
              "now_",
              "number",
              "oauth",
              "object",
              "objective",
              "obsolete",
              "ocaml",
              "octopres",
              "official",
              "old-",
              "old.",
              "old_",
              "onboard",
              "online",
              "only",
              "open",
              "opencv",
              "opengl",
              "openshift",
              "openwrt",
              "option",
              "oracle",
              "org-",
              "org.",
              "org_",
              "origin",
              "original",
              "orm-",
              "orm.",
              "orm_",
              "osx-",
              "osx_",
              "our-",
              "our.",
              "our_",
              "out-",
              "out.",
              "out_",
              "output",
              "over",
              "overview",
              "own-",
              "own.",
              "own_",
              "pack",
              "package",
              "packet",
              "page",
              "panel",
              "paper",
              "paperclip",
              "para",
              "parallax",
              "parallel",
              "parse",
              "parser",
              "parsing",
              "particle",
              "party",
              "password",
              "patch",
              "path",
              "pattern",
              "payment",
              "paypal",
              "pdf-",
              "pdf.",
              "pdf_",
              "pebble",
              "people",
              "perl",
              "personal",
              "phalcon",
              "phoenix",
              "phone",
              "phonegap",
              "photo",
              "php-",
              "php.",
              "php_",
              "physic",
              "picker",
              "pipeline",
              "platform",
              "play",
              "player",
              "please",
              "plu-",
              "plu.",
              "plu_",
              "plug-in",
              "plugin",
              "plupload",
              "png-",
              "png.",
              "png_",
              "poker",
              "polyfill",
              "polymer",
              "pool",
              "pop-",
              "pop.",
              "pop_",
              "popcorn",
              "popup",
              "port",
              "portable",
              "portal",
              "portfolio",
              "post",
              "power",
              "powered",
              "powerful",
              "prelude",
              "pretty",
              "preview",
              "principle",
              "print",
              "pro-",
              "pro.",
              "pro_",
              "problem",
              "proc",
              "product",
              "profile",
              "profiler",
              "program",
              "progres",
              "project",
              "protocol",
              "prototype",
              "provider",
              "proxy",
              "public",
              "pull",
              "puppet",
              "pure",
              "purpose",
              "push",
              "pusher",
              "pyramid",
              "python",
              "quality",
              "query",
              "queue",
              "quick",
              "rabbitmq",
              "rack",
              "radio",
              "rail",
              "railscast",
              "random",
              "range",
              "raspberry",
              "rdf-",
              "rdf.",
              "rdf_",
              "react",
              "reactive",
              "read",
              "reader",
              "readme",
              "ready",
              "real",
              "real-time",
              "reality",
              "realtime",
              "recipe",
              "recorder",
              "red-",
              "red.",
              "red_",
              "reddit",
              "redi",
              "redmine",
              "reference",
              "refinery",
              "refresh",
              "registry",
              "related",
              "release",
              "remote",
              "rendering",
              "repo",
              "report",
              "request",
              "require",
              "required",
              "requirej",
              "research",
              "resource",
              "response",
              "resque",
              "rest",
              "restful",
              "resume",
              "reveal",
              "reverse",
              "review",
              "riak",
              "rich",
              "right",
              "ring",
              "robot",
              "role",
              "room",
              "router",
              "routing",
              "rpc-",
              "rpc.",
              "rpc_",
              "rpg-",
              "rpg.",
              "rpg_",
              "rspec",
              "ruby-",
              "ruby.",
              "ruby_",
              "rule",
              "run-",
              "run.",
              "run_",
              "runner",
              "running",
              "runtime",
              "rust",
              "rvm-",
              "rvm.",
              "rvm_",
              "salt",
              "sample",
              "sandbox",
              "sas-",
              "sas.",
              "sas_",
              "sbt-",
              "sbt.",
              "sbt_",
              "scala",
              "scalable",
              "scanner",
              "schema",
              "scheme",
              "school",
              "science",
              "scraper",
              "scratch",
              "screen",
              "script",
              "scroll",
              "scs-",
              "scs.",
              "scs_",
              "sdk-",
              "sdk.",
              "sdk_",
              "sdl-",
              "sdl.",
              "sdl_",
              "search",
              "secure",
              "security",
              "see-",
              "see.",
              "see_",
              "seed",
              "select",
              "selector",
              "selenium",
              "semantic",
              "sencha",
              "send",
              "sentiment",
              "serie",
              "server",
              "service",
              "session",
              "set-",
              "set.",
              "set_",
              "setting",
              "setup",
              "sha1",
              "sha2",
              "sha256",
              "share",
              "shared",
              "sharing",
              "sheet",
              "shell",
              "shield",
              "shipping",
              "shop",
              "shopify",
              "shortener",
              "should",
              "show",
              "showcase",
              "side",
              "silex",
              "simple",
              "simulator",
              "single",
              "site",
              "skeleton",
              "sketch",
              "skin",
              "slack",
              "slide",
              "slider",
              "slim",
              "small",
              "smart",
              "smtp",
              "snake",
              "snapshot",
              "snippet",
              "soap",
              "social",
              "socket",
              "software",
              "solarized",
              "solr",
              "solution",
              "solver",
              "some",
              "soon",
              "source",
              "space",
              "spark",
              "spatial",
              "spec",
              "sphinx",
              "spine",
              "spotify",
              "spree",
              "spring",
              "sprite",
              "sql-",
              "sql.",
              "sql_",
              "sqlite",
              "ssh-",
              "ssh.",
              "ssh_",
              "stack",
              "staging",
              "standard",
              "stanford",
              "start",
              "started",
              "starter",
              "startup",
              "stat",
              "statamic",
              "state",
              "static",
              "statistic",
              "statsd",
              "statu",
              "steam",
              "step",
              "still",
              "stm-",
              "stm.",
              "stm_",
              "storage",
              "store",
              "storm",
              "story",
              "strategy",
              "stream",
              "streaming",
              "string",
              "stripe",
              "structure",
              "studio",
              "study",
              "stuff",
              "style",
              "sublime",
              "sugar",
              "suite",
              "summary",
              "super",
              "support",
              "supported",
              "svg-",
              "svg.",
              "svg_",
              "svn-",
              "svn.",
              "svn_",
              "swagger",
              "swift",
              "switch",
              "switcher",
              "symfony",
              "symphony",
              "sync",
              "synopsi",
              "syntax",
              "system",
              "tab-",
              "tab.",
              "tab_",
              "table",
              "tag-",
              "tag.",
              "tag_",
              "talk",
              "target",
              "task",
              "tcp-",
              "tcp.",
              "tcp_",
              "tdd-",
              "tdd.",
              "tdd_",
              "team",
              "tech",
              "template",
              "term",
              "terminal",
              "testing",
              "tetri",
              "text",
              "textmate",
              "theme",
              "theory",
              "three",
              "thrift",
              "time",
              "timeline",
              "timer",
              "tiny",
              "tinymce",
              "tip-",
              "tip.",
              "tip_",
              "title",
              "todo",
              "todomvc",
              "token",
              "tool",
              "toolbox",
              "toolkit",
              "top-",
              "top.",
              "top_",
              "tornado",
              "touch",
              "tower",
              "tracker",
              "tracking",
              "traffic",
              "training",
              "transfer",
              "translate",
              "transport",
              "tree",
              "trello",
              "try-",
              "try.",
              "try_",
              "tumblr",
              "tut-",
              "tut.",
              "tut_",
              "tutorial",
              "tweet",
              "twig",
              "twitter",
              "type",
              "typo",
              "ubuntu",
              "uiview",
              "ultimate",
              "under",
              "unit",
              "unity",
              "universal",
              "unix",
              "update",
              "updated",
              "upgrade",
              "upload",
              "uploader",
              "uri-",
              "uri.",
              "uri_",
              "url-",
              "url.",
              "url_",
              "usage",
              "usb-",
              "usb.",
              "usb_",
              "use-",
              "use.",
              "use_",
              "used",
              "useful",
              "user",
              "using",
              "util",
              "utilitie",
              "utility",
              "vagrant",
              "validator",
              "value",
              "variou",
              "varnish",
              "version",
              "via-",
              "via.",
              "via_",
              "video",
              "view",
              "viewer",
              "vim-",
              "vim.",
              "vim_",
              "vimrc",
              "virtual",
              "vision",
              "visual",
              "vpn",
              "want",
              "warning",
              "watch",
              "watcher",
              "wave",
              "way-",
              "way.",
              "way_",
              "weather",
              "web-",
              "web_",
              "webapp",
              "webgl",
              "webhook",
              "webkit",
              "webrtc",
              "website",
              "websocket",
              "welcome",
              "what",
              "what'",
              "when",
              "where",
              "which",
              "why-",
              "why.",
              "why_",
              "widget",
              "wifi",
              "wiki",
              "win-",
              "win.",
              "win_",
              "window",
              "wip-",
              "wip.",
              "wip_",
              "within",
              "without",
              "wizard",
              "word",
              "wordpres",
              "work",
              "worker",
              "workflow",
              "working",
              "workshop",
              "world",
              "wrapper",
              "write",
              "writer",
              "writing",
              "written",
              "www-",
              "www.",
              "www_",
              "xamarin",
              "xcode",
              "xml-",
              "xml.",
              "xml_",
              "xmpp",
              "xxxxxx",
              "yahoo",
              "yaml",
              "yandex",
              "yeoman",
              "yet-",
              "yet.",
              "yet_",
              "yii-",
              "yii.",
              "yii_",
              "youtube",
              "yui-",
              "yui.",
              "yui_",
              "zend",
              "zero",
              "zip-",
              "zip.",
              "zip_",
              "zsh-",
              "zsh.",
              "zsh_"
            ]
          },
          {
            "regexTarget": "line",
            "regexes": [
              {
                "source": "--mount=type=secret,",
                "flags": ""
              },
              {
                "source": `import[ \\t]+{[ \\t\\w,]+}[ \\t]+from[ \\t]+['"][^'"]+['"]`,
                "flags": ""
              }
            ]
          },
          {
            "condition": "AND",
            "regexTarget": "line",
            "regexes": [
              {
                "source": 'LICENSE[^=]*=\\s*"[^"]+',
                "flags": ""
              },
              {
                "source": 'LIC_FILES_CHKSUM[^=]*=\\s*"[^"]+',
                "flags": ""
              },
              {
                "source": 'SRC[^=]*=\\s*"[a-zA-Z0-9]+',
                "flags": ""
              }
            ],
            "paths": [
              {
                "source": "\\.bb$",
                "flags": ""
              },
              {
                "source": "\\.bbappend$",
                "flags": ""
              },
              {
                "source": "\\.bbclass$",
                "flags": ""
              },
              {
                "source": "\\.inc$",
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "github-app-token",
        "regex": {
          "source": "(?:ghu|ghs)_[0-9a-zA-Z]{36}",
          "flags": ""
        },
        "keywords": [
          "ghu_",
          "ghs_"
        ],
        "entropy": 3,
        "allowlists": [
          {
            "paths": [
              {
                "source": "(?:^|/)@octokit/auth-token/README\\.md$",
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "github-fine-grained-pat",
        "regex": {
          "source": "github_pat_\\w{82}",
          "flags": ""
        },
        "keywords": [
          "github_pat_"
        ],
        "entropy": 3
      },
      {
        "id": "github-oauth",
        "regex": {
          "source": "gho_[0-9a-zA-Z]{36}",
          "flags": ""
        },
        "keywords": [
          "gho_"
        ],
        "entropy": 3
      },
      {
        "id": "github-pat",
        "regex": {
          "source": "ghp_[0-9a-zA-Z]{36}",
          "flags": ""
        },
        "keywords": [
          "ghp_"
        ],
        "entropy": 3,
        "allowlists": [
          {
            "paths": [
              {
                "source": "(?:^|/)@octokit/auth-token/README\\.md$",
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "github-refresh-token",
        "regex": {
          "source": "ghr_[0-9a-zA-Z]{36}",
          "flags": ""
        },
        "keywords": [
          "ghr_"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-cicd-job-token",
        "regex": {
          "source": "glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}",
          "flags": ""
        },
        "keywords": [
          "glcbt-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-deploy-token",
        "regex": {
          "source": "gldt-[0-9a-zA-Z_\\-]{20}",
          "flags": ""
        },
        "keywords": [
          "gldt-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-feature-flag-client-token",
        "regex": {
          "source": "glffct-[0-9a-zA-Z_\\-]{20}",
          "flags": ""
        },
        "keywords": [
          "glffct-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-feed-token",
        "regex": {
          "source": "glft-[0-9a-zA-Z_\\-]{20}",
          "flags": ""
        },
        "keywords": [
          "glft-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-incoming-mail-token",
        "regex": {
          "source": "glimt-[0-9a-zA-Z_\\-]{25}",
          "flags": ""
        },
        "keywords": [
          "glimt-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-kubernetes-agent-token",
        "regex": {
          "source": "glagent-[0-9a-zA-Z_\\-]{50}",
          "flags": ""
        },
        "keywords": [
          "glagent-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-oauth-app-secret",
        "regex": {
          "source": "gloas-[0-9a-zA-Z_\\-]{64}",
          "flags": ""
        },
        "keywords": [
          "gloas-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-pat",
        "regex": {
          "source": "glpat-[\\w-]{20}",
          "flags": ""
        },
        "keywords": [
          "glpat-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-pat-routable",
        "regex": {
          "source": "\\bglpat-[0-9a-zA-Z_-]{27,300}\\.[0-9a-z]{2}[0-9a-z]{7}\\b",
          "flags": ""
        },
        "keywords": [
          "glpat-"
        ],
        "entropy": 4
      },
      {
        "id": "gitlab-ptt",
        "regex": {
          "source": "glptt-[0-9a-f]{40}",
          "flags": ""
        },
        "keywords": [
          "glptt-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-rrt",
        "regex": {
          "source": "GR1348941[\\w-]{20}",
          "flags": ""
        },
        "keywords": [
          "gr1348941"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-runner-authentication-token",
        "regex": {
          "source": "glrt-[0-9a-zA-Z_\\-]{20}",
          "flags": ""
        },
        "keywords": [
          "glrt-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-runner-authentication-token-routable",
        "regex": {
          "source": "\\bglrt-t\\d_[0-9a-zA-Z_\\-]{27,300}\\.[0-9a-z]{2}[0-9a-z]{7}\\b",
          "flags": ""
        },
        "keywords": [
          "glrt-"
        ],
        "entropy": 4
      },
      {
        "id": "gitlab-scim-token",
        "regex": {
          "source": "glsoat-[0-9a-zA-Z_\\-]{20}",
          "flags": ""
        },
        "keywords": [
          "glsoat-"
        ],
        "entropy": 3
      },
      {
        "id": "gitlab-session-cookie",
        "regex": {
          "source": "_gitlab_session=[0-9a-z]{32}",
          "flags": ""
        },
        "keywords": [
          "_gitlab_session="
        ],
        "entropy": 3
      },
      {
        "id": "gitter-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:gitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "gitter"
        ]
      },
      {
        "id": "gocardless-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:gocardless)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(live_[a-z0-9\\-_=]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "live_",
          "gocardless"
        ]
      },
      {
        "id": "grafana-api-key",
        "regex": {
          "source": `\\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "eyjrijoi"
        ],
        "entropy": 3
      },
      {
        "id": "grafana-cloud-api-token",
        "regex": {
          "source": `\\b(glc_[A-Za-z0-9+/]{32,400}={0,3})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "glc_"
        ],
        "entropy": 3
      },
      {
        "id": "grafana-service-account-token",
        "regex": {
          "source": `\\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "glsa_"
        ],
        "entropy": 3
      },
      {
        "id": "harness-api-key",
        "regex": {
          "source": "(?:pat|sat)\\.[a-zA-Z0-9_-]{22}\\.[a-zA-Z0-9]{24}\\.[a-zA-Z0-9]{20}",
          "flags": ""
        },
        "keywords": [
          "pat.",
          "sat."
        ]
      },
      {
        "id": "hashicorp-tf-api-token",
        "regex": {
          "source": "[a-z0-9]{14}\\.(?:atlasv1)\\.[a-z0-9\\-_=]{60,70}",
          "flags": "i"
        },
        "keywords": [
          "atlasv1"
        ],
        "entropy": 3.5
      },
      {
        "id": "hashicorp-tf-password",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:administrator_login_password|password)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}("[a-z0-9=_\\-]{8,20}")(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "administrator_login_password",
          "password"
        ],
        "entropy": 2,
        "scopePath": {
          "source": "\\.(?:tf|hcl)$",
          "flags": "i"
        }
      },
      {
        "id": "heroku-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:heroku)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "heroku"
        ]
      },
      {
        "id": "heroku-api-key-v2",
        "regex": {
          "source": `\\b((HRKU-AA[0-9a-zA-Z_-]{58}))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "hrku-aa"
        ],
        "entropy": 4
      },
      {
        "id": "hubspot-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:hubspot)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "hubspot"
        ]
      },
      {
        "id": "huggingface-access-token",
        "regex": {
          "source": `\\b(hf_(?:[a-z]{34}))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "hf_"
        ],
        "entropy": 2
      },
      {
        "id": "huggingface-organization-api-token",
        "regex": {
          "source": `\\b(api_org_(?:[a-z]{34}))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "api_org_"
        ],
        "entropy": 2
      },
      {
        "id": "infracost-api-token",
        "regex": {
          "source": `\\b(ico-[a-zA-Z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "ico-"
        ],
        "entropy": 3
      },
      {
        "id": "intercom-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:intercom)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{60})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "intercom"
        ]
      },
      {
        "id": "intra42-client-secret",
        "regex": {
          "source": `\\b(s-s4t2(?:ud|af)-[abcdef0123456789]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "intra",
          "s-s4t2ud-",
          "s-s4t2af-"
        ],
        "entropy": 3
      },
      {
        "id": "jfrog-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{73})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "jfrog",
          "artifactory",
          "bintray",
          "xray"
        ]
      },
      {
        "id": "jfrog-identity-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "jfrog",
          "artifactory",
          "bintray",
          "xray"
        ]
      },
      {
        "id": "jwt",
        "regex": {
          "source": `\\b(ey[a-zA-Z0-9]{17,}\\.ey[a-zA-Z0-9\\/\\\\_-]{17,}\\.(?:[a-zA-Z0-9\\/\\\\_-]{10,}={0,2})?)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "ey"
        ],
        "entropy": 3
      },
      {
        "id": "jwt-base64",
        "regex": {
          "source": "\\bZXlK(?:(?<alg>aGJHY2lPaU)|(?<apu>aGNIVWlPaU)|(?<apv>aGNIWWlPaU)|(?<aud>aGRXUWlPaU)|(?<b64>aU5qUWlP)|(?<crit>amNtbDBJanBi)|(?<cty>amRIa2lPaU)|(?<epk>bGNHc2lPbn)|(?<enc>bGJtTWlPaU)|(?<jku>cWEzVWlPaU)|(?<jwk>cWQyc2lPb)|(?<iss>cGMzTWlPaU)|(?<iv>cGRpSTZJ)|(?<kid>cmFXUWlP)|(?<key_ops>clpYbGZiM0J6SWpwY)|(?<kty>cmRIa2lPaUp)|(?<nonce>dWIyNWpaU0k2)|(?<p2c>d01tTWlP)|(?<p2s>d01uTWlPaU)|(?<ppt>d2NIUWlPaU)|(?<sub>emRXSWlPaU)|(?<svt>emRuUWlP)|(?<tag>MFlXY2lPaU)|(?<typ>MGVYQWlPaUp)|(?<url>MWNtd2l)|(?<use>MWMyVWlPaUp)|(?<ver>MlpYSWlPaU)|(?<version>MlpYSnphVzl1SWpv)|(?<x>NElqb2)|(?<x5c>NE5XTWlP)|(?<x5t>NE5YUWlPaU)|(?<x5ts256>NE5YUWpVekkxTmlJNkl)|(?<x5u>NE5YVWlPaU)|(?<zip>NmFYQWlPaU))[a-zA-Z0-9\\/\\\\_+\\-\\r\\n]{40,}={0,2}",
          "flags": ""
        },
        "keywords": [
          "zxlk"
        ],
        "entropy": 2
      },
      {
        "id": "kraken-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:kraken)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9\\/=_\\+\\-]{80,90})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "kraken"
        ]
      },
      {
        "id": "kubernetes-secret-yaml",
        "regex": {
          "source": `(?:\\bkind:[ \\t]*["']?\\bsecret\\b["']?(?:[\\s\\S]){0,200}?\\bdata:(?:[\\s\\S]){0,100}?\\s+([\\w.-]+:(?:[ \\t]*(?:\\||>[-+]?)\\s+)?[ \\t]*(?:["']?[a-z0-9+/]{10,}={0,3}["']?|\\{\\{[ \\t\\w"|$:=,.-]+}}|""|''))|\\bdata:(?:[\\s\\S]){0,100}?\\s+([\\w.-]+:(?:[ \\t]*(?:\\||>[-+]?)\\s+)?[ \\t]*(?:["']?[a-z0-9+/]{10,}={0,3}["']?|\\{\\{[ \\t\\w"|$:=,.-]+}}|""|''))(?:[\\s\\S]){0,200}?\\bkind:[ \\t]*["']?\\bsecret\\b["']?)`,
          "flags": "i"
        },
        "keywords": [
          "secret"
        ],
        "scopePath": {
          "source": "\\.ya?ml$",
          "flags": "i"
        },
        "allowlists": [
          {
            "regexes": [
              {
                "source": `[\\w.-]+:(?:[ \\t]*(?:\\||>[-+]?)\\s+)?[ \\t]*(?:\\{\\{[ \\t\\w"|$:=,.-]+}}|""|'')`,
                "flags": ""
              }
            ]
          },
          {
            "regexTarget": "match",
            "regexes": [
              {
                "source": "(kind:(?:[\\s\\S])+\\n---\\n(?:[\\s\\S])+\\bdata:|data:(?:[\\s\\S])+\\n---\\n(?:[\\s\\S])+\\bkind:)",
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "kucoin-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:kucoin)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{24})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "kucoin"
        ]
      },
      {
        "id": "kucoin-secret-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:kucoin)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "kucoin"
        ]
      },
      {
        "id": "launchdarkly-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:launchdarkly)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "launchdarkly"
        ]
      },
      {
        "id": "linear-api-key",
        "regex": {
          "source": "lin_api_[a-z0-9]{40}",
          "flags": "i"
        },
        "keywords": [
          "lin_api_"
        ],
        "entropy": 2
      },
      {
        "id": "linear-client-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:linear)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "linear"
        ],
        "entropy": 2
      },
      {
        "id": "linkedin-client-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:linked[_-]?in)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{14})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "linkedin",
          "linked_in",
          "linked-in"
        ],
        "entropy": 2
      },
      {
        "id": "linkedin-client-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:linked[_-]?in)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "linkedin",
          "linked_in",
          "linked-in"
        ],
        "entropy": 2
      },
      {
        "id": "lob-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:lob)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}((live|test)_[a-f0-9]{35})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "test_",
          "live_"
        ]
      },
      {
        "id": "lob-pub-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:lob)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}((test|live)_pub_[a-f0-9]{31})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "test_pub",
          "live_pub",
          "_pub"
        ]
      },
      {
        "id": "looker-client-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:looker)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "looker"
        ]
      },
      {
        "id": "looker-client-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:looker)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{24})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "looker"
        ]
      },
      {
        "id": "mailchimp-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:MailchimpSDK.initialize|mailchimp)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32}-us\\d\\d)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "mailchimp"
        ]
      },
      {
        "id": "mailgun-private-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(key-[a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "mailgun"
        ]
      },
      {
        "id": "mailgun-pub-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(pubkey-[a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "mailgun"
        ]
      },
      {
        "id": "mailgun-signing-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "mailgun"
        ]
      },
      {
        "id": "mapbox-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:mapbox)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(pk\\.[a-z0-9]{60}\\.[a-z0-9]{22})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "mapbox"
        ]
      },
      {
        "id": "mattermost-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:mattermost)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{26})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "mattermost"
        ]
      },
      {
        "id": "maxmind-license-key",
        "regex": {
          "source": `\\b([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "_mmk"
        ],
        "entropy": 4
      },
      {
        "id": "messagebird-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:message[_-]?bird)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{25})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "messagebird",
          "message-bird",
          "message_bird"
        ]
      },
      {
        "id": "messagebird-client-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:message[_-]?bird)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "messagebird",
          "message-bird",
          "message_bird"
        ]
      },
      {
        "id": "microsoft-teams-webhook",
        "regex": {
          "source": "https://[a-z0-9]+\\.webhook\\.office\\.com/webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}",
          "flags": ""
        },
        "keywords": [
          "webhook.office.com",
          "webhookb2",
          "incomingwebhook"
        ]
      },
      {
        "id": "netlify-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:netlify)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{40,46})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "netlify"
        ]
      },
      {
        "id": "new-relic-browser-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(NRJS-[a-f0-9]{19})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "nrjs-"
        ]
      },
      {
        "id": "new-relic-insert-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(NRII-[a-z0-9-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "nrii-"
        ]
      },
      {
        "id": "new-relic-user-api-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "new-relic",
          "newrelic",
          "new_relic"
        ]
      },
      {
        "id": "new-relic-user-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(NRAK-[a-z0-9]{27})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "nrak"
        ]
      },
      {
        "id": "notion-api-token",
        "regex": {
          "source": `\\b(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "ntn_"
        ],
        "entropy": 4
      },
      {
        "id": "npm-access-token",
        "regex": {
          "source": `\\b(npm_[a-z0-9]{36})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "npm_"
        ],
        "entropy": 2
      },
      {
        "id": "nuget-config-password",
        "regex": {
          "source": '<add key=\\"(?:(?:ClearText)?Password)\\"\\s*value=\\"(.{8,})\\"\\s*/>',
          "flags": "i"
        },
        "keywords": [
          "<add key="
        ],
        "entropy": 1,
        "scopePath": {
          "source": "nuget\\.config$",
          "flags": "i"
        },
        "allowlists": [
          {
            "regexes": [
              {
                "source": "33f!!lloppa",
                "flags": ""
              },
              {
                "source": "hal\\+9ooo_da!sY",
                "flags": ""
              },
              {
                "source": "^\\%\\S.*\\%$",
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "nytimes-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:nytimes|new-york-times,|newyorktimes)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "nytimes",
          "new-york-times",
          "newyorktimes"
        ]
      },
      {
        "id": "octopus-deploy-api-key",
        "regex": {
          "source": `\\b(API-[A-Z0-9]{26})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "api-"
        ],
        "entropy": 3
      },
      {
        "id": "okta-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:(?:[Oo]kta|OKTA))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(00[\\w=\\-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "okta"
        ],
        "entropy": 4
      },
      {
        "id": "openai-api-key",
        "regex": {
          "source": `\\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "t3blbkfj"
        ],
        "entropy": 3
      },
      {
        "id": "openshift-user-token",
        "regex": {
          "source": "\\b(sha256~[\\w-]{43})(?:[^\\w-]|$)",
          "flags": ""
        },
        "keywords": [
          "sha256~"
        ],
        "entropy": 3.5
      },
      {
        "id": "perplexity-api-key",
        "regex": {
          "source": `\\b(pplx-[a-zA-Z0-9]{48})(?:[\\x60'"\\s;]|\\\\[nr]|$|\\b)`,
          "flags": ""
        },
        "keywords": [
          "pplx-"
        ],
        "entropy": 4
      },
      {
        "id": "plaid-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:plaid)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(access-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "plaid"
        ]
      },
      {
        "id": "plaid-client-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:plaid)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{24})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "plaid"
        ],
        "entropy": 3.5
      },
      {
        "id": "plaid-secret-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:plaid)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{30})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "plaid"
        ],
        "entropy": 3.5
      },
      {
        "id": "planetscale-api-token",
        "regex": {
          "source": `\\b(pscale_tkn_[\\w=\\.-]{32,64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "pscale_tkn_"
        ],
        "entropy": 3
      },
      {
        "id": "planetscale-oauth-token",
        "regex": {
          "source": `\\b(pscale_oauth_[\\w=\\.-]{32,64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "pscale_oauth_"
        ],
        "entropy": 3
      },
      {
        "id": "planetscale-password",
        "regex": {
          "source": `\\b(pscale_pw_[\\w=\\.-]{32,64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "pscale_pw_"
        ],
        "entropy": 3
      },
      {
        "id": "postman-api-token",
        "regex": {
          "source": `\\b(PMAK-[a-f0-9]{24}\\-[a-f0-9]{34})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "pmak-"
        ],
        "entropy": 3
      },
      {
        "id": "prefect-api-token",
        "regex": {
          "source": `\\b(pnu_[a-zA-Z0-9]{36})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "pnu_"
        ],
        "entropy": 2
      },
      {
        "id": "private-key",
        "regex": {
          "source": "-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\\s\\S-]{64,}?KEY(?: BLOCK)?-----",
          "flags": "i"
        },
        "keywords": [
          "-----begin"
        ]
      },
      {
        "id": "privateai-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:private[_-]?ai)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "privateai",
          "private_ai",
          "private-ai"
        ],
        "entropy": 3
      },
      {
        "id": "pulumi-api-token",
        "regex": {
          "source": `\\b(pul-[a-f0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "pul-"
        ],
        "entropy": 2
      },
      {
        "id": "pypi-upload-token",
        "regex": {
          "source": "pypi-AgEIcHlwaS5vcmc[\\w-]{50,1000}",
          "flags": ""
        },
        "keywords": [
          "pypi-ageichlwas5vcmc"
        ],
        "entropy": 3
      },
      {
        "id": "rapidapi-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:rapidapi)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{50})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "rapidapi"
        ]
      },
      {
        "id": "readme-api-token",
        "regex": {
          "source": `\\b(rdme_[a-z0-9]{70})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "rdme_"
        ],
        "entropy": 2
      },
      {
        "id": "rubygems-api-token",
        "regex": {
          "source": `\\b(rubygems_[a-f0-9]{48})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "rubygems_"
        ],
        "entropy": 2
      },
      {
        "id": "scalingo-api-token",
        "regex": {
          "source": `\\b(tk-us-[\\w-]{48})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "tk-us-"
        ],
        "entropy": 2
      },
      {
        "id": "sendbird-access-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:sendbird)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sendbird"
        ]
      },
      {
        "id": "sendbird-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:sendbird)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sendbird"
        ]
      },
      {
        "id": "sendgrid-api-token",
        "regex": {
          "source": `\\b(SG\\.[a-z0-9=_\\-\\.]{66})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sg."
        ],
        "entropy": 2
      },
      {
        "id": "sendinblue-api-token",
        "regex": {
          "source": `\\b(xkeysib-[a-f0-9]{64}\\-[a-z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "xkeysib-"
        ],
        "entropy": 2
      },
      {
        "id": "sentry-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:sentry)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sentry"
        ],
        "entropy": 3
      },
      {
        "id": "sentry-org-token",
        "regex": {
          "source": "\\bsntrys_eyJpYXQiO[a-zA-Z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)[a-zA-Z0-9+/]{10,200}={0,2}_[a-zA-Z0-9+/]{43}(?:[^a-zA-Z0-9+/]|$)",
          "flags": ""
        },
        "keywords": [
          "sntrys_eyjpyxqio"
        ],
        "entropy": 4.5
      },
      {
        "id": "sentry-user-token",
        "regex": {
          "source": `\\b(sntryu_[a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "sntryu_"
        ],
        "entropy": 3.5
      },
      {
        "id": "settlemint-application-access-token",
        "regex": {
          "source": `\\b(sm_aat_[a-zA-Z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "sm_aat"
        ],
        "entropy": 3
      },
      {
        "id": "settlemint-personal-access-token",
        "regex": {
          "source": `\\b(sm_pat_[a-zA-Z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "sm_pat"
        ],
        "entropy": 3
      },
      {
        "id": "settlemint-service-access-token",
        "regex": {
          "source": `\\b(sm_sat_[a-zA-Z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "sm_sat"
        ],
        "entropy": 3
      },
      {
        "id": "shippo-api-token",
        "regex": {
          "source": `\\b(shippo_(?:live|test)_[a-fA-F0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "shippo_"
        ],
        "entropy": 2
      },
      {
        "id": "shopify-access-token",
        "regex": {
          "source": "shpat_[a-fA-F0-9]{32}",
          "flags": ""
        },
        "keywords": [
          "shpat_"
        ],
        "entropy": 2
      },
      {
        "id": "shopify-custom-access-token",
        "regex": {
          "source": "shpca_[a-fA-F0-9]{32}",
          "flags": ""
        },
        "keywords": [
          "shpca_"
        ],
        "entropy": 2
      },
      {
        "id": "shopify-private-app-access-token",
        "regex": {
          "source": "shppa_[a-fA-F0-9]{32}",
          "flags": ""
        },
        "keywords": [
          "shppa_"
        ],
        "entropy": 2
      },
      {
        "id": "shopify-shared-secret",
        "regex": {
          "source": "shpss_[a-fA-F0-9]{32}",
          "flags": ""
        },
        "keywords": [
          "shpss_"
        ],
        "entropy": 2
      },
      {
        "id": "sidekiq-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:BUNDLE_ENTERPRISE__CONTRIBSYS__COM|BUNDLE_GEMS__CONTRIBSYS__COM)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{8}:[a-f0-9]{8})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "bundle_enterprise__contribsys__com",
          "bundle_gems__contribsys__com"
        ]
      },
      {
        "id": "sidekiq-sensitive-url",
        "regex": {
          "source": "\\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems.contribsys.com|enterprise.contribsys.com)(?:[\\/|\\#|\\?|:]|$)",
          "flags": "i"
        },
        "keywords": [
          "gems.contribsys.com",
          "enterprise.contribsys.com"
        ]
      },
      {
        "id": "slack-app-token",
        "regex": {
          "source": "xapp-\\d-[A-Z0-9]+-\\d+-[a-z0-9]+",
          "flags": "i"
        },
        "keywords": [
          "xapp"
        ],
        "entropy": 2
      },
      {
        "id": "slack-bot-token",
        "regex": {
          "source": "xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
          "flags": ""
        },
        "keywords": [
          "xoxb"
        ],
        "entropy": 3
      },
      {
        "id": "slack-config-access-token",
        "regex": {
          "source": "xoxe.xox[bp]-\\d-[A-Z0-9]{163,166}",
          "flags": "i"
        },
        "keywords": [
          "xoxe.xoxb-",
          "xoxe.xoxp-"
        ],
        "entropy": 2
      },
      {
        "id": "slack-config-refresh-token",
        "regex": {
          "source": "xoxe-\\d-[A-Z0-9]{146}",
          "flags": "i"
        },
        "keywords": [
          "xoxe-"
        ],
        "entropy": 2
      },
      {
        "id": "slack-legacy-bot-token",
        "regex": {
          "source": "xoxb-[0-9]{8,14}-[a-zA-Z0-9]{18,26}",
          "flags": ""
        },
        "keywords": [
          "xoxb"
        ],
        "entropy": 2
      },
      {
        "id": "slack-legacy-token",
        "regex": {
          "source": "xox[os]-\\d+-\\d+-\\d+-[a-fA-F\\d]+",
          "flags": ""
        },
        "keywords": [
          "xoxo",
          "xoxs"
        ],
        "entropy": 2
      },
      {
        "id": "slack-legacy-workspace-token",
        "regex": {
          "source": "xox[ar]-(?:\\d-)?[0-9a-zA-Z]{8,48}",
          "flags": ""
        },
        "keywords": [
          "xoxa",
          "xoxr"
        ],
        "entropy": 2
      },
      {
        "id": "slack-user-token",
        "regex": {
          "source": "xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}",
          "flags": ""
        },
        "keywords": [
          "xoxp-",
          "xoxe-"
        ],
        "entropy": 2
      },
      {
        "id": "slack-webhook-url",
        "regex": {
          "source": "(?:https?://)?hooks.slack.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}",
          "flags": ""
        },
        "keywords": [
          "hooks.slack.com"
        ]
      },
      {
        "id": "snyk-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:snyk[_.-]?(?:(?:api|oauth)[_.-]?)?(?:key|token))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "snyk"
        ]
      },
      {
        "id": "sonar-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:sonar[_.-]?(login|token))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}((?:squ_|sqp_|sqa_)?[a-z0-9=_\\-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sonar"
        ],
        "secretGroup": 2
      },
      {
        "id": "sourcegraph-access-token",
        "regex": {
          "source": `\\b(\\b(sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}|sgp_[a-fA-F0-9]{40}|[a-fA-F0-9]{40})\\b)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sgp_",
          "sourcegraph"
        ],
        "entropy": 3
      },
      {
        "id": "square-access-token",
        "regex": {
          "source": `\\b((?:EAAA|sq0atp-)[\\w-]{22,60})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "sq0atp-",
          "eaaa"
        ],
        "entropy": 2
      },
      {
        "id": "squarespace-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:squarespace)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "squarespace"
        ]
      },
      {
        "id": "stripe-access-token",
        "regex": {
          "source": `\\b((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "sk_test",
          "sk_live",
          "sk_prod",
          "rk_test",
          "rk_live",
          "rk_prod"
        ],
        "entropy": 2
      },
      {
        "id": "sumologic-access-id",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:(?:[Ss]umo|SUMO))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(su[a-zA-Z0-9]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sumo"
        ],
        "entropy": 3
      },
      {
        "id": "sumologic-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:(?:[Ss]umo|SUMO))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "sumo"
        ],
        "entropy": 3
      },
      {
        "id": "telegram-bot-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:telegr)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9]{5,16}:(?:A)[a-z0-9_\\-]{34})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "telegr"
        ]
      },
      {
        "id": "travisci-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:travis)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{22})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "travis"
        ]
      },
      {
        "id": "twilio-api-key",
        "regex": {
          "source": "SK[0-9a-fA-F]{32}",
          "flags": ""
        },
        "keywords": [
          "sk"
        ],
        "entropy": 3
      },
      {
        "id": "twitch-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:twitch)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{30})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "twitch"
        ]
      },
      {
        "id": "twitter-access-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{45})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "twitter"
        ]
      },
      {
        "id": "twitter-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9]{15,25}-[a-zA-Z0-9]{20,40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "twitter"
        ]
      },
      {
        "id": "twitter-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{25})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "twitter"
        ]
      },
      {
        "id": "twitter-api-secret",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{50})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "twitter"
        ]
      },
      {
        "id": "twitter-bearer-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(A{22}[a-zA-Z0-9%]{80,100})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "twitter"
        ]
      },
      {
        "id": "typeform-api-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:typeform)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(tfp_[a-z0-9\\-_\\.=]{59})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "tfp_"
        ]
      },
      {
        "id": "vault-batch-token",
        "regex": {
          "source": `\\b(hvb\\.[\\w-]{138,300})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": ""
        },
        "keywords": [
          "hvb."
        ],
        "entropy": 4
      },
      {
        "id": "vault-service-token",
        "regex": {
          "source": `\\b((?:hvs\\.[\\w-]{90,120}|s\\.(?:[a-z0-9]{24})))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "hvs.",
          "s."
        ],
        "entropy": 3.5,
        "allowlists": [
          {
            "regexes": [
              {
                "source": "s\\.[A-Za-z]{24}",
                "flags": ""
              }
            ]
          }
        ]
      },
      {
        "id": "yandex-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(t1\\.[A-Z0-9a-z_-]+[=]{0,2}\\.[A-Z0-9a-z_-]{86}[=]{0,2})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "yandex"
        ]
      },
      {
        "id": "yandex-api-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(AQVN[A-Za-z0-9_\\-]{35,38})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "yandex"
        ]
      },
      {
        "id": "yandex-aws-access-token",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(YC[a-zA-Z0-9_\\-]{38})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "yandex"
        ]
      },
      {
        "id": "zendesk-secret-key",
        "regex": {
          "source": `[\\w.-]{0,50}?(?:zendesk)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
          "flags": "i"
        },
        "keywords": [
          "zendesk"
        ]
      }
    ];
    PATH_RULES2 = [
      {
        "id": "pkcs12-file",
        "path": {
          "source": "(?:^|\\/)[^\\/]+\\.p(?:12|fx)$",
          "flags": "i"
        }
      }
    ];
    GLOBAL_ALLOWLIST2 = {
      "paths": [
        "gitleaks\\.toml",
        "\\.(?:bmp|gif|jpe?g|png|svg|tiff?)$",
        "\\.(?:eot|[ot]tf|woff2?)$",
        "\\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$",
        "go\\.(?:mod|sum|work(?:\\.sum)?)$",
        "(?:^|/)vendor/modules\\.txt$",
        "(?:^|/)vendor/(?:github\\.com|golang\\.org/x|google\\.golang\\.org|gopkg\\.in|istio\\.io|k8s\\.io|sigs\\.k8s\\.io)(?:/.*)?$",
        "(?:^|/)gradlew(?:\\.bat)?$",
        "(?:^|/)gradle\\.lockfile$",
        "(?:^|/)mvnw(?:\\.cmd)?$",
        "(?:^|/)\\.mvn/wrapper/MavenWrapperDownloader\\.java$",
        "(?:^|/)node_modules(?:/.*)?$",
        "(?:^|/)(?:deno\\.lock|npm-shrinkwrap\\.json|package-lock\\.json|pnpm-lock\\.yaml|yarn\\.lock)$",
        "(?:^|/)bower_components(?:/.*)?$",
        "(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\\.min)?\\.js(?:\\.map)?$",
        "(?:^|/)javascript\\.json$",
        "(?:^|/)(?:Pipfile|poetry)\\.lock$",
        "(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$",
        "(?:^|/)(?:lib(?:64)?/python[23](?:\\.\\d{1,2})+|python/[23](?:\\.\\d{1,2})+/lib(?:64)?)(?:/.*)?$",
        "(?:^|/)[a-z0-9_.]+-[0-9.]+\\.dist-info(?:/.+)?$",
        "(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$",
        "\\.gem$",
        "verification-metadata\\.xml",
        "Database.refactorlog",
        "(?:^|/)\\.git$"
      ],
      "regexes": [
        {
          "source": "^true|false|null$",
          "flags": "i"
        },
        {
          "source": "^(?:a+|b+|c+|d+|e+|f+|g+|h+|i+|j+|k+|l+|m+|n+|o+|p+|q+|r+|s+|t+|u+|v+|w+|x+|y+|z+|\\*+|\\.+)$",
          "flags": "i"
        },
        {
          "source": "^\\$(?:\\d+|{\\d+})$",
          "flags": ""
        },
        {
          "source": "^\\$(?:[A-Z_]+|[a-z_]+)$",
          "flags": ""
        },
        {
          "source": "^\\${(?:[A-Z_]+|[a-z_]+)}$",
          "flags": ""
        },
        {
          "source": "^\\{\\{[ \\t]*[\\w ().|]+[ \\t]*}}$",
          "flags": ""
        },
        {
          "source": `^\\$\\{\\{[ \\t]*(?:(?:env|github|secrets|vars)(?:\\.[A-Za-z]\\w+)+[\\w "'&./=|]*)[ \\t]*}}$`,
          "flags": ""
        },
        {
          "source": "^%(?:[A-Z_]+|[a-z_]+)%$",
          "flags": ""
        },
        {
          "source": "^%[+\\-# 0]?[bcdeEfFgGoOpqstTUvxX]$",
          "flags": ""
        },
        {
          "source": "^\\{\\d{0,2}}$",
          "flags": ""
        },
        {
          "source": "^@(?:[A-Z_]+|[a-z_]+)@$",
          "flags": ""
        },
        {
          "source": "^/Users/[a-z0-9]+/[\\w .-/]+$",
          "flags": "i"
        },
        {
          "source": "^/(?:bin|etc|home|opt|tmp|usr|var)/[\\w ./-]+$",
          "flags": ""
        }
      ],
      "stopwords": [
        "014df517-39d1-4453-b7b3-9930c563627c",
        "abcdefghijklmnopqrstuvwxyz"
      ]
    };
  }
});

// src/verifier/sg-cand-1/scanner.ts
function alreadyRedacted2(secret) {
  if (!secret.includes("SECRETGATE_")) return false;
  const rest = secret.replace(PLACEHOLDER3, "");
  return rest.length < secret.length && rest.length < MIN_REMAINDER;
}
function compileAllowlist2(a) {
  return {
    condition: a.condition === "AND" ? "AND" : "OR",
    regexTarget: a.regexTarget ?? "secret",
    regexes: (a.regexes ?? []).map((r) => new RegExp(r.source, r.flags)),
    stopwords: a.stopwords ?? [],
    paths: (a.paths ?? []).map((r) => new RegExp(r.source, r.flags))
  };
}
function unquote3(v) {
  const first = v[0];
  if ((first === '"' || first === "'" || first === "`") && v.length >= 2 && v[v.length - 1] === first) {
    return v.slice(1, -1);
  }
  return v;
}
function looksLikeInterpolation2(v) {
  return /^\$\{[^{}]*\}$/.test(v) || // ${VAR}, ${this.key}, ${env:DB_PASSWORD}
  /^\$\([^()]*\)$/.test(v) || // $(cat /run/secrets/db)
  /^#\{.*\}$/.test(v) || // Ruby / CoffeeScript #{...}
  /^\{\{.*\}\}$/.test(v) || // Jinja / Go / Handlebars {{ ... }}
  /^\{[A-Za-z_][\w.]*\}$/.test(v) || // Python str.format {settings.api_key}
  /^%\([A-Za-z_]\w*\)[a-z]$/.test(v) || // printf mapping %(db_password)s
  /^<%=?[\s\S]*%>$/.test(v);
}
function onlyDescribesItself(v) {
  if (v.length > 64 || !/^[A-Za-z][A-Za-z _.-]*$/.test(v)) return false;
  const words = v.split(/[ _.-]+|(?<=[a-z])(?=[A-Z])/).filter((w) => w !== "");
  return words.length >= 2 && words.every((w) => DESCRIBING_WORDS.has(w.toLowerCase()));
}
function looksLikePlaceholder2(raw) {
  const v = unquote3(raw);
  const low = v.toLowerCase();
  if (PLACEHOLDER_WORDS2.has(low)) return true;
  if (/^[*x•.\-_]+$/.test(v)) return true;
  if (/[*•]{4,}/.test(v)) return true;
  if (/[A-Z0-9]EXAMPLE$/.test(v)) return true;
  if (onlyDescribesItself(v)) return true;
  if (/^\$\{?[a-z_][\w]*\}?$/i.test(v)) return true;
  if (looksLikeInterpolation2(v.trim())) return true;
  if (/^%[a-z_]+%$/i.test(v)) return true;
  if (/^<[^>]+>$/.test(v)) return true;
  if (/^[a-z]+$/.test(low) && new Set(low).size <= 3) return true;
  return false;
}
function looksLikeFilesystemPath2(raw) {
  const v = unquote3(raw);
  if (!/^(?:\/|\.\.?\/|~\/|[A-Za-z]:[\\/])/.test(v)) return false;
  const separators = (v.match(/[\\/]/g) ?? []).length;
  if (separators < 2) return false;
  return /^[A-Za-z0-9._\-\\/: ]+$/.test(v);
}
function assignedName2(text, lineStart, valueStart) {
  const before = text.slice(Math.max(lineStart, valueStart - 160), valueStart);
  const head = before.replace(/[\s"'`=:>,|?]+$/, "");
  const phrase = /[\w.\- \t]*$/.exec(head)[0];
  return phrase.split(/[ \t]+/).filter((w) => w !== "");
}
function namedPublic2(name) {
  const label = name.slice(-3).join(" ");
  const m = PUBLIC_NAME2.exec(label);
  return m !== null && !CREDENTIAL_WORD.test(label.slice(m.index + m[0].length));
}
function notASecretInContext2(secret, name) {
  const last = name[name.length - 1];
  if (last !== void 0 && alnum2(last).length >= 6 && alnum2(last) === alnum2(unquote3(secret))) return true;
  if (/^pk_(?:test|live)_/.test(unquote3(secret))) return true;
  if (/(?:gpg|pgp)[ _.-]?key/i.test(name.slice(-3).join(" ")) && !/^[0-9A-Fa-f \t]+$/.test(unquote3(secret))) return false;
  return namedPublic2(name);
}
function isRuleSourceText2(secret) {
  RULE_SOURCE_BLOB2 ??= COMPILED2.flatMap((r) => [r.re.source, JSON.stringify(r.re.source).slice(1, -1)]).join("\0");
  return !secret.includes("\0") && RULE_SOURCE_BLOB2.includes(secret);
}
function lineStarts2(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") starts.push(i + 1);
  }
  return starts;
}
function lineAt2(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = lo + hi + 1 >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}
function lineText2(text, starts, line) {
  const start = starts[line];
  const end = line + 1 < starts.length ? starts[line + 1] - 1 : text.length;
  return text.slice(start, end);
}
function allowlistMatches2(a, secret, target, sourcePath) {
  const checks = [];
  if (a.regexes.length > 0) checks.push(a.regexes.some((re) => re.test(target)));
  if (a.stopwords.length > 0) {
    const lowerSecret = secret.toLowerCase();
    checks.push(a.stopwords.some((s) => lowerSecret.includes(s)));
  }
  if (a.paths.length > 0) checks.push(sourcePath !== void 0 && a.paths.some((re) => re.test(sourcePath)));
  if (checks.length === 0) return false;
  return a.condition === "AND" ? checks.every(Boolean) : checks.some(Boolean);
}
function pickSecret2(match, secretGroup) {
  const indices = match.indices;
  if (secretGroup && secretGroup > 0 && match[secretGroup] !== void 0) {
    const [s2, e2] = indices[secretGroup];
    return { secret: match[secretGroup], start: s2, end: e2 };
  }
  for (let g = 1; g < match.length; g++) {
    if (match[g] !== void 0 && match[g].length > 0) {
      const [s2, e2] = indices[g];
      return { secret: match[g], start: s2, end: e2 };
    }
  }
  const [s, e] = indices[0];
  return { secret: match[0], start: s, end: e };
}
function scan2(text, cfg = {}) {
  if (text.length === 0) return [];
  if (cfg.sourcePath) {
    if (GLOBAL_PATHS2.some((re) => re.test(cfg.sourcePath))) return [];
    if (isAllowedPath2(cfg.sourcePath, cfg.allowlist)) return [];
  }
  const lower = text.toLowerCase();
  const starts = lineStarts2(text);
  const pragmaLines = cfg.pragmas === false ? /* @__PURE__ */ new Set() : pragmaAllowedLines2(text);
  const findings = [];
  const deadline = cfg.deadlineMs !== void 0 ? performance.now() + cfg.deadlineMs : Number.POSITIVE_INFINITY;
  for (const rule of COMPILED2) {
    if (performance.now() > deadline) throw new ScanBudgetError2(cfg.deadlineMs);
    if (isDisabledRule2(rule.id, cfg.allowlist)) continue;
    if (rule.scope && cfg.sourcePath && !rule.scope.test(cfg.sourcePath)) continue;
    if (rule.keywords.length > 0 && !rule.keywords.some((k) => lower.includes(k))) continue;
    rule.re.lastIndex = 0;
    for (const match of text.matchAll(rule.re)) {
      const { secret, start, end } = pickSecret2(match, rule.secretGroup);
      if (secret.length === 0) continue;
      if (alreadyRedacted2(secret)) continue;
      if (rule.post && !rule.post(secret)) continue;
      if (rule.postMatch && !rule.postMatch(secret, match[0])) continue;
      if (isRuleSourceText2(secret)) continue;
      if (looksLikePlaceholder2(secret)) continue;
      if (GITHUB_TOKEN_RULES2.has(rule.id) && EIGHT_IN_A_ROW2.test(secret)) continue;
      const entropy = shannonEntropy2(secret);
      if (rule.entropy !== void 0 && entropy <= rule.entropy) continue;
      const line = lineAt2(starts, start);
      if (pragmaLines.has(line)) continue;
      if (NAME_TRUSTING_RULES2.has(rule.id) && notASecretInContext2(secret, assignedName2(text, starts[line], start))) continue;
      const fullMatch = match[0];
      let allowed = false;
      for (const a of rule.allowlists) {
        const target = a.regexTarget === "match" ? fullMatch : a.regexTarget === "line" ? lineText2(text, starts, line) : secret;
        if (allowlistMatches2(a, secret, target, cfg.sourcePath)) {
          allowed = true;
          break;
        }
      }
      if (allowed) continue;
      if (GLOBAL_REGEXES2.length > 0 && GLOBAL_REGEXES2.some((re) => re.test(secret))) continue;
      if (GLOBAL_STOPWORDS2.length > 0 && GLOBAL_STOPWORDS2.some((s) => secret.toLowerCase().includes(s))) continue;
      if (isAllowedValue2(secret, cfg.allowlist)) continue;
      findings.push({ ruleId: rule.id, match: fullMatch, secret, start, end, entropy, line });
    }
  }
  return dedupe2(findings, text);
}
function isGloballyAllowedPath(path) {
  return GLOBAL_PATHS2.some((re) => re.test(path));
}
function traceMatches(text, cfg = {}, extraRules = []) {
  if (text.length === 0) return [];
  if (cfg.sourcePath) {
    if (isGloballyAllowedPath(cfg.sourcePath)) return [];
    if (isAllowedPath2(cfg.sourcePath, cfg.allowlist)) return [];
  }
  const lower = text.toLowerCase();
  const starts = lineStarts2(text);
  const pragmaLines = cfg.pragmas === false ? /* @__PURE__ */ new Set() : pragmaAllowedLines2(text);
  const nameTrusting = /* @__PURE__ */ new Set([...NAME_TRUSTING_RULES2, ...extraRules.filter((r) => r.nameTrusting).map((r) => r.id)]);
  const extra = extraRules.map((r) => ({
    id: r.id,
    re: new RegExp(r.re.source, [...new Set(`${r.re.flags}dg`)].join("")),
    entropy: r.entropy,
    secretGroup: r.secretGroup,
    keywords: r.keywords,
    allowlists: []
  }));
  const out = [];
  for (const rule of [...COMPILED2, ...extra]) {
    if (isDisabledRule2(rule.id, cfg.allowlist)) continue;
    if (rule.scope && cfg.sourcePath && !rule.scope.test(cfg.sourcePath)) continue;
    if (rule.keywords.length > 0 && !rule.keywords.some((k) => lower.includes(k))) continue;
    const postRest = POST_BESIDES_PLACEHOLDER[rule.id];
    for (const match of text.matchAll(rule.re)) {
      const { secret, start, end } = pickSecret2(match, rule.secretGroup);
      if (secret.length === 0) continue;
      const gates = /* @__PURE__ */ new Set();
      const placeholder = looksLikePlaceholder2(secret);
      if (alreadyRedacted2(secret)) gates.add("redacted");
      if (rule.post) {
        const passes = rule.post(secret);
        if (postRest === void 0) {
          if (!passes) gates.add("post");
        } else {
          const rest = postRest(secret);
          if (passes !== (rest && !placeholder))
            throw new Error(`traceMatches: the post gate of ${rule.id} is no longer its placeholder test and POST_BESIDES_PLACEHOLDER`);
          if (!rest) gates.add("post");
        }
      }
      if (rule.postMatch && !rule.postMatch(secret, match[0])) gates.add("post-match");
      if (isRuleSourceText2(secret)) gates.add("rule-source");
      if (placeholder) gates.add("placeholder");
      if (GITHUB_TOKEN_RULES2.has(rule.id) && EIGHT_IN_A_ROW2.test(secret)) gates.add("repeated-character");
      const entropy = shannonEntropy2(secret);
      if (rule.entropy !== void 0 && entropy <= rule.entropy) gates.add("entropy");
      const line = lineAt2(starts, start);
      if (pragmaLines.has(line)) gates.add("pragma");
      if (nameTrusting.has(rule.id) && notASecretInContext2(secret, assignedName2(text, starts[line], start))) gates.add("name-context");
      const fullMatch = match[0];
      const lowerSecret = secret.toLowerCase();
      for (const a of rule.allowlists) {
        const target = a.regexTarget === "match" ? fullMatch : a.regexTarget === "line" ? lineText2(text, starts, line) : secret;
        if (!allowlistMatches2(a, secret, target, cfg.sourcePath)) continue;
        if (a.stopwords.some((s) => lowerSecret.includes(s))) gates.add("rule-stopword");
        if (a.regexes.some((re) => re.test(target)) || cfg.sourcePath !== void 0 && a.paths.some((re) => re.test(cfg.sourcePath)))
          gates.add("rule-allowlist");
      }
      if (GLOBAL_REGEXES2.some((re) => re.test(secret))) gates.add("global-regex");
      if (GLOBAL_STOPWORDS2.some((s) => lowerSecret.includes(s))) gates.add("global-stopword");
      if (isAllowedValue2(secret, cfg.allowlist)) gates.add("user-value");
      out.push({ ruleId: rule.id, match: fullMatch, secret, start, end, entropy, line, gates: [...gates] });
    }
  }
  return out;
}
function dedupeFindings(findings, text) {
  return dedupe2(findings, text);
}
function dedupe2(findings, text) {
  const sorted = [...findings].sort((a, b) => a.start - b.start || b.end - a.end);
  const kept = [];
  for (const f of sorted) {
    const other = kept[kept.length - 1];
    if (other === void 0 || f.start >= other.end) {
      kept.push(f);
      continue;
    }
    const preferF = specificity2(f.ruleId) > specificity2(other.ruleId);
    if (f.end <= other.end) {
      const remainder = other.end - other.start - (f.end - f.start);
      if (preferF && remainder < MIN_REMAINDER) kept[kept.length - 1] = f;
      continue;
    }
    const named = preferF ? f : other;
    const secret = text.slice(other.start, f.end);
    kept[kept.length - 1] = { ...named, match: secret, secret, start: other.start, end: f.end, entropy: shannonEntropy2(secret), line: other.line };
  }
  return kept;
}
var ScanBudgetError2, PLACEHOLDER3, MIN_REMAINDER, IIN2, PLACEHOLDER_WORDS2, DESCRIBING_WORDS, NAME_TRUSTING_RULES2, alnum2, PUBLIC_NAME2, CREDENTIAL_WORD, GITHUB_TOKEN_RULES2, EIGHT_IN_A_ROW2, BUILTIN_RULES2, COMPILED2, RULE_SOURCE_BLOB2, PATH_RULES_COMPILED2, GLOBAL_PATHS2, GLOBAL_REGEXES2, GLOBAL_STOPWORDS2, POST_BESIDES_PLACEHOLDER, specificity2;
var init_scanner2 = __esm({
  "src/verifier/sg-cand-1/scanner.ts"() {
    "use strict";
    init_allowlist2();
    init_entropy2();
    init_luhn();
    init_pragma();
    init_rules_gen();
    ScanBudgetError2 = class extends Error {
      constructor(ms) {
        super(`scan exceeded its ${ms}ms budget`);
        this.name = "ScanBudgetError";
      }
    };
    PLACEHOLDER3 = /SECRETGATE_[0-9a-f]{12,16}/g;
    MIN_REMAINDER = 6;
    IIN2 = /^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d{2})\d{12})$/;
    PLACEHOLDER_WORDS2 = /* @__PURE__ */ new Set([
      "password",
      "passwd",
      "pass",
      "secret",
      "changeme",
      "change-me",
      "example",
      "examplepassword",
      "test",
      "testpassword",
      "token",
      "your_password",
      "yourpassword",
      "admin",
      "root",
      "user",
      "username",
      "guest",
      "none",
      "null",
      "redacted",
      "hunter2",
      "placeholder"
    ]);
    DESCRIBING_WORDS = /* @__PURE__ */ new Set([
      ...["a", "an", "the", "my", "your", "our", "this", "that", "is", "not", "no", "real", "super", "very", "top", "some", "any"],
      ...["secret", "secrets", "token", "tokens", "key", "keys", "api", "apikey", "password", "passwd", "pass", "pwd", "passphrase"],
      ...["credential", "credentials", "auth", "access", "private", "client", "user", "admin", "service", "account", "bearer"],
      ...["test", "testing", "example", "sample", "demo", "dummy", "fake", "mock", "foo", "bar", "baz", "value", "string", "text"],
      ...["here", "goes", "change", "me", "changeme", "replace", "insert", "enter", "put", "with", "placeholder", "todo", "default"]
    ]);
    NAME_TRUSTING_RULES2 = /* @__PURE__ */ new Set(["generic-api-key", "password-assignment"]);
    alnum2 = (v) => v.toLowerCase().replace(/[^a-z0-9]/g, "");
    PUBLIC_NAME2 = /(?:pub(?:lic)?[ _.-]?key|(?:gpg|pgp)[ _.-]?key|cache[ _.-]?key|fingerprint)(s?)(?![a-z])/i;
    CREDENTIAL_WORD = /key|api|secret|token|passw|passphrase|private|credential|auth/i;
    GITHUB_TOKEN_RULES2 = /* @__PURE__ */ new Set(["github-pat", "github-fine-grained-pat", "github-oauth", "github-app-token", "github-refresh-token"]);
    EIGHT_IN_A_ROW2 = /(.)\1{7}/;
    BUILTIN_RULES2 = [
      {
        id: "credit-card-number",
        // The lookarounds exclude a DECIMAL context, not just an adjacent digit. On
        // a 42k-file corpus, 231 of 250 card findings were SVG path/ellipse
        // coordinates and the rest geo fixtures: a long fraction satisfies Luhn
        // roughly one time in ten, and vector art emits thousands of them. A PAN is
        // never written immediately after a decimal point, nor immediately before
        // one followed by digits.
        re: /(?<![\d.-])(\d(?:[ -]?\d){12,18})(?![\d-])(?!\.\d)/dg,
        keywords: [],
        allowlists: [],
        post: (secret) => {
          const digits = secret.replace(/[ -]/g, "");
          return IIN2.test(digits) && luhnValid2(digits);
        }
      },
      // Credentials embedded in a URL / connection string: scheme://[user]:PASSWORD@host
      // (postgres, mysql, mongodb+srv, redis, amqp, https basic-auth, …). gitleaks
      // ships no generic rule for this and it is an extremely common leak. The
      // captured group is the PASSWORD; a placeholder-ish value is skipped.
      {
        id: "url-credentials",
        // The scheme is bounded and anchored on a non-scheme character: `\b` fired
        // after every `.`/`-`, making `x://a.a.a.…` quadratic (6 s on 160 KB), and
        // the scan deadline is only checked between rules.
        re: /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,31}:\/\/[^\s:/@]{0,256}:([^\s:/@]{3,256})@[^\s]+/dgi,
        keywords: ["://"],
        allowlists: [],
        post: (secret) => !looksLikePlaceholder2(secret),
        // The username and the scheme are only knowable from the whole match, so
        // this gate can't live in `post`. 44 of 196 URL-credential findings on the
        // corpus repeated one or the other — the canonical docker-compose and
        // tutorial string, where the password IS `postgres`, `root` or `mongodb`.
        // EQUALITY, never containment: a password that merely BEGINS with the
        // username still fires. (Spelling that counter-example out as a real URL
        // here would trip the repo's own self-scan, which reads this comment.)
        postMatch: (secret, match) => {
          const m = /^([a-z][a-z0-9+.-]*):\/\/([^\s:/@]*):/i.exec(match);
          if (!m) return true;
          const low = secret.toLowerCase();
          const scheme = m[1].toLowerCase().split("+")[0];
          return low !== m[2].toLowerCase() && low !== scheme;
        }
      },
      // QUOTED password / secret assignment with a BROADER value charset than
      // gitleaks' generic-api-key (which stops at `[\w.=-]`, missing `$!@#…`).
      // Quoted-only on purpose: an unquoted value can't be told apart from ordinary
      // code (`secret === undefined`, `apiKey = getKey()`), which floods false
      // positives — quoted values after a secret keyword are almost always literals.
      // Entropy-gated and placeholder-filtered.
      {
        id: "password-assignment",
        re: /(?:password|passwd|pwd|secret|access[_-]?key|api[_-]?key|auth[_-]?token)["']?\s*(?:[:=]|:=|=>)\s*(?:"([^"\n]{6,200})"|'([^'\n]{6,200})'|`([^`\n]{6,200})`)/dgi,
        keywords: ["password", "passwd", "pwd", "secret", "key", "token"],
        entropy: 3,
        allowlists: [],
        // Whitespace disqualifies the value. gitleaks' generic-api-key stops at
        // `[\w.=-]`, so upstream never matches a spaced value at all; this rule
        // widened the charset to catch punctuation-heavy passwords, and that
        // widening is exactly what let prose in. 155 of 649 findings on the corpus
        // held a space, and every sampled one was a UI label or a sentence
        // (`"password": "Client Secret"` in Airflow's connection-form metadata).
        // The cost is a spaced passphrase, which this rule now leaves to a real
        // password manager — the same trade-off the README already states.
        post: (secret) => !/\s/.test(secret) && !looksLikePlaceholder2(secret) && !looksLikeFilesystemPath2(secret) && !alreadyRedacted2(secret)
      },
      // Credentials a coding agent's .env commonly holds and gitleaks ships no rule
      // for (fed one by one to both engines, gitleaks 8.30 missed all four). The
      // vendor prefix carries the confidence, so no keyword context is required;
      // the length ranges absorb a format revision, the entropy gate a dummy.
      {
        id: "groq-api-key",
        re: /(?<![A-Za-z0-9_])(gsk_[A-Za-z0-9]{48,60})(?![A-Za-z0-9])/dg,
        keywords: ["gsk_"],
        entropy: 3,
        allowlists: []
      },
      {
        id: "replicate-api-token",
        re: /(?<![A-Za-z0-9_])(r8_[A-Za-z0-9]{35,40})(?![A-Za-z0-9])/dg,
        keywords: ["r8_"],
        entropy: 3,
        allowlists: []
      },
      {
        id: "xai-api-key",
        re: /(?<![A-Za-z0-9_-])(xai-[A-Za-z0-9]{70,100})(?![A-Za-z0-9])/dg,
        keywords: ["xai-"],
        entropy: 3,
        allowlists: []
      },
      // Anyone holding the URL can post as the webhook; the token is its last part.
      {
        id: "discord-webhook-url",
        re: /https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/(?:v\d{1,2}\/)?webhooks\/\d{17,20}\/([\w-]{60,80})(?![\w-])/dgi,
        keywords: ["discord"],
        entropy: 3,
        allowlists: []
      }
    ];
    COMPILED2 = [
      ...RULES2.map((r) => ({
        id: r.id,
        re: new RegExp(r.regex.source, r.regex.flags.includes("g") ? r.regex.flags + "d" : r.regex.flags + "dg"),
        entropy: r.entropy,
        secretGroup: r.secretGroup,
        keywords: r.keywords,
        allowlists: (r.allowlists ?? []).map(compileAllowlist2),
        scope: r.scopePath ? new RegExp(r.scopePath.source, r.scopePath.flags) : void 0
      })),
      ...BUILTIN_RULES2
    ];
    PATH_RULES_COMPILED2 = PATH_RULES2.map((r) => ({ id: r.id, re: new RegExp(r.path.source, r.path.flags.replaceAll(/[gy]/g, "")) }));
    GLOBAL_PATHS2 = GLOBAL_ALLOWLIST2.paths.map((p) => new RegExp(p));
    GLOBAL_REGEXES2 = GLOBAL_ALLOWLIST2.regexes.map((r) => new RegExp(r.source, r.flags));
    GLOBAL_STOPWORDS2 = GLOBAL_ALLOWLIST2.stopwords;
    POST_BESIDES_PLACEHOLDER = {
      "url-credentials": () => true,
      "password-assignment": (secret) => !/\s/.test(secret) && !looksLikeFilesystemPath2(secret) && !alreadyRedacted2(secret)
    };
    specificity2 = (ruleId) => ruleId === "generic-api-key" ? 0 : ruleId === "password-assignment" ? 1 : 2;
  }
});

// src/verifier/generator.ts
import { posix } from "path";
function assignedName3(text, valueStart) {
  const lineStart = text.lastIndexOf("\n", valueStart - 1) + 1;
  const before = text.slice(Math.max(lineStart, valueStart - 200), valueStart);
  const operator = /[\s"'`]*(?:=>|:=|\?=|\|\||[=:>,])[\s"'`=]*(?:(?:bearer|basic|token)[ \t]+)?$/i.exec(before);
  if (!operator) return void 0;
  const left = before.slice(0, operator.index);
  const url = /(?:([\w.$-]+)["'`]?[ \t]*(?:=>|:=|\?=|=|:)[ \t]*["'`]?)?[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s/@]*$/.exec(left);
  if (url) return url[1];
  const name = /[\w.$-]+$/.exec(left);
  return name ? name[0] : void 0;
}
function lineStartsOf(text) {
  const starts = [0];
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
  return starts;
}
function lineIndexAt(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = lo + hi + 1 >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}
function codePoints(text, from, to) {
  let n = to - from;
  for (let i = from; i < to - 1; i++) {
    const c = text.charCodeAt(i);
    if (c >= 55296 && c <= 56319) {
      const d = text.charCodeAt(i + 1);
      if (d >= 56320 && d <= 57343) {
        n--;
        i++;
      }
    }
  }
  return n;
}
function candidateRecords(text, opts = {}) {
  const maxLine = opts.maxLine ?? 1e3;
  const cfg = opts.sourcePath ? { sourcePath: opts.sourcePath } : {};
  const traceCfg = opts.allowlist !== void 0 ? { ...cfg, allowlist: opts.allowlist } : cfg;
  const starts = lineStartsOf(text);
  const lineEnd = (i) => {
    const end = i + 1 < starts.length ? starts[i + 1] - 1 : text.length;
    return end > starts[i] && text[end - 1] === "\r" ? end - 1 : end;
  };
  const live = [];
  for (const m of traceMatches(text, traceCfg, EXTRA_RULES)) {
    const gate = m.gates.find((g) => KEPT_GATES.has(g));
    if (gate === void 0) live.push(m);
  }
  const own = dedupeFindings(
    live.filter((m) => !EXTRA_IDS.has(m.ruleId)),
    text
  );
  const extra = EXTRA_RULES.flatMap((rule) => live.filter((m) => m.ruleId === rule.id)).map(
    (m) => m.ruleId === GENERIC_KEYWORD.id ? { ...m, name: /^[\w.$-]+/.exec(m.match)?.[0] } : m
  );
  const kept = dedupeFindings(
    [...own.map((m) => ({ ...m, rule: m.ruleId, ruleId: TOP_RANK_ID })), ...extra.map((m) => ({ ...m, rule: m.ruleId, ruleId: LOWEST_RANK_ID }))],
    text
  ).sort((a, b) => a.start - b.start);
  const reported = opts.reported === false ? void 0 : scan2(text, cfg);
  const show = (from, to) => text.slice(from, to);
  const cut = (i) => i < 0 || i >= starts.length ? null : show(starts[i], Math.min(lineEnd(i), starts[i] + maxLine));
  const place = (m) => {
    const line = lineIndexAt(starts, m.start);
    const endLine = lineIndexAt(starts, Math.max(m.start, m.end - 1));
    return { line, endLine, start: m.start - starts[line], end: m.end - starts[endLine] };
  };
  return kept.map((m) => {
    const at = place(m);
    const filters = { entropy: false, placeholder: false, allowlist: false, stopword: false, context: false, pragma: false };
    for (const g of m.gates) {
      const flag = FLAG_OF_GATE[g];
      if (flag) filters[flag] = true;
    }
    const lineLength = lineEnd(at.line) - starts[at.line];
    const inLine = Math.min(m.end - m.start, lineLength - at.start);
    const lineFrom = lineLength <= maxLine ? 0 : Math.max(0, Math.min(at.start - Math.floor((maxLine - Math.min(inLine, maxLine)) / 2), lineLength - maxLine));
    const from = starts[at.line] + lineFrom;
    const name = m.name ?? assignedName3(text, m.start);
    const record = {
      generator: GENERATOR,
      revision: REVISION,
      file: opts.sourcePath ?? null,
      ext: opts.sourcePath ? posix.extname(opts.sourcePath).toLowerCase() : "",
      rule: m.rule,
      line: at.line + 1,
      start: at.start,
      end: at.end,
      cpStart: codePoints(text, starts[at.line], m.start),
      cpEnd: codePoints(text, starts[at.endLine], m.end),
      endLine: at.endLine + 1,
      offset: m.start,
      length: m.end - m.start,
      value: show(m.start, m.end),
      name: name === void 0 || name === null ? null : name,
      lineText: show(from, Math.min(lineEnd(at.line), from + maxLine)),
      lineFrom,
      prevLine: cut(at.line - 1),
      nextLine: cut(at.endLine + 1),
      entropy: Number(m.entropy.toFixed(4)),
      filters,
      ...reported !== void 0 ? { reported: reported.some((f) => overlaps2(f, m)) } : {},
      masked: false
    };
    return record;
  });
}
function genericKeywordCost(text) {
  const lower = text.toLowerCase();
  const n = lower.length;
  const runEnd = new Int32Array(n + 1);
  runEnd[n] = n;
  for (let i = n - 1; i >= 0; i--) {
    const c = lower.charCodeAt(i);
    const name = c >= 97 && c <= 122 || c >= 48 && c <= 57 || c === 95 || c === 46 || c === 36 || c === 45 || c >= 65 && c <= 90;
    runEnd[i] = name ? i + 1 < n && runEnd[i + 1] > i + 1 ? runEnd[i + 1] : i + 1 : i;
  }
  const blanks = new Int32Array(n + 1);
  for (let i = n - 1; i >= 0; i--) {
    const c = lower.charCodeAt(i);
    blanks[i] = c === 32 || c === 9 ? blanks[i + 1] + 1 : 0;
  }
  const after = (end) => {
    let at = end;
    while (at < n && (lower[at] === '"' || lower[at] === "'" || lower[at] === "`" || lower[at] === "\\" || lower[at] === "]" || lower[at] === ")")) at++;
    let steps = blanks[at];
    at += blanks[at];
    const sep4 = /^(?::=|=>|==|!=|:|=)/.exec(lower.slice(at, at + 2));
    if (sep4) steps += blanks[at + sep4[0].length] * PER_BLANK_AFTER_SEPARATOR;
    return steps;
  };
  const afterRun = /* @__PURE__ */ new Map();
  let cost = n;
  for (const k of KEYWORDS2) {
    for (let at = lower.indexOf(k); at !== -1; at = lower.indexOf(k, at + 1)) {
      const end = runEnd[at];
      let tail = afterRun.get(end);
      if (tail === void 0) afterRun.set(end, tail = after(end));
      cost += end - at + PER_KEYWORD_STEPS + tail;
    }
  }
  return cost;
}
var GENERATOR, REVISION, KEYWORDS2, NAME_CHAR, QUOTES, SEPARATOR, SCHEME_WORDS, SCHEME, VALUE, GENERIC_KEYWORD, AUTH_VALUE_CHAR, AUTH_SCHEME, EXTRA_RULES, EXTRA_IDS, KEPT_GATES, FLAG_OF_GATE, LOWEST_RANK_ID, TOP_RANK_ID, overlaps2, PER_KEYWORD_STEPS, PER_BLANK_AFTER_SEPARATOR;
var init_generator = __esm({
  "src/verifier/generator.ts"() {
    "use strict";
    init_scanner2();
    GENERATOR = "sg-cand-1";
    REVISION = 1;
    KEYWORDS2 = ["password", "passwd", "pwd", "pass", "secret", "token", "key", "api", "auth", "credential", "cred", "nonce", "salt"];
    NAME_CHAR = String.raw`[\w.$-]`;
    QUOTES = ['"', "'", "`"];
    SEPARATOR = "(?::=|=>|==|!=|:|=)";
    SCHEME_WORDS = "(?:bearer|basic|token|digest|negotiate|apikey) +";
    SCHEME = `(?:${SCHEME_WORDS}|(?!${SCHEME_WORDS}))`;
    VALUE = [
      ...QUOTES.map((q) => `${q}${SCHEME}([^${q}\\r\\n]{4,256})${q}`),
      ...QUOTES.map((q) => `\\\\${q}${SCHEME}([^${q}\\r\\n]{4,256})\\\\${q}`),
      String.raw`(?!\\?["'\x60])${SCHEME}(?!\\?["'\x60])([^\s;,]{4,256})(?![^\s;,])`
    ].join("|");
    GENERIC_KEYWORD = Object.freeze({
      id: "generic-keyword",
      keywords: KEYWORDS2,
      // Judged like the engine's two rules that trust a name, for the `context` flag.
      nameTrusting: true,
      re: new RegExp(
        [
          // biome-ignore lint/complexity/noUselessStringRaw: as the frozen generator writes it
          String.raw`(?<!${NAME_CHAR})${NAME_CHAR}*?(?:${KEYWORDS2.join("|")})${NAME_CHAR}*`,
          String.raw`(?:\\?["'\x60])?[\])]?`,
          `[ \\t]*${SEPARATOR}[ \\t]*`,
          String.raw`(?:\[|(?!\[))`,
          `(?:${VALUE})`
        ].join(""),
        "i"
      )
    });
    AUTH_VALUE_CHAR = "[A-Za-z0-9._~+/=-]";
    AUTH_SCHEME = Object.freeze({
      id: "auth-scheme",
      keywords: ["bearer", "basic"],
      re: new RegExp(`\\b(?:bearer|basic) +(${AUTH_VALUE_CHAR}{16,512})(?!${AUTH_VALUE_CHAR})`, "i")
    });
    EXTRA_RULES = [GENERIC_KEYWORD, AUTH_SCHEME];
    EXTRA_IDS = new Set(EXTRA_RULES.map((r) => r.id));
    KEPT_GATES = /* @__PURE__ */ new Set(["redacted", "post", "post-match", "rule-source", "user-value"]);
    FLAG_OF_GATE = {
      entropy: "entropy",
      placeholder: "placeholder",
      "rule-allowlist": "allowlist",
      "global-regex": "allowlist",
      "rule-stopword": "stopword",
      "global-stopword": "stopword",
      "name-context": "context",
      "repeated-character": "context",
      pragma: "pragma"
    };
    LOWEST_RANK_ID = "generic-api-key";
    TOP_RANK_ID = "sg-cand-1:engine-rule";
    overlaps2 = (a, b) => a.start < b.end && b.start < a.end;
    PER_KEYWORD_STEPS = 1500;
    PER_BLANK_AFTER_SEPARATOR = 8;
  }
});

// src/verifier/host.ts
function webAssembly() {
  const api = globalThis.WebAssembly;
  if (api === void 0) throw new Error("this runtime has no WebAssembly");
  return api;
}
function roleOf(name) {
  if (name === "__wbindgen_init_externref_table") return "initTable";
  for (const [stem, role] of STEMS) {
    if (name.startsWith(stem) && /^[0-9a-f]{8,}$/.test(name.slice(stem.length))) return role;
  }
  return null;
}
function checkImports(module) {
  const names = {};
  for (const i of webAssembly().Module.imports(module)) {
    const role = i.module === IMPORT_MODULE && i.kind === "function" ? roleOf(i.name) : null;
    if (role === null || names[role]) throw new Error(`the WebAssembly module asks for an unexpected import: ${i.module} ${i.name}`);
    names[role] = i.name;
  }
  if (Object.keys(names).length !== 5) throw new Error("the WebAssembly module is not a sky-web build");
  return names;
}
function verifierFromModule(module, modelBytes, wordsBytes) {
  const names = checkImports(module);
  let wasm;
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true, fatal: true });
  const encoder = new TextEncoder();
  const bytes = () => new Uint8Array(wasm.memory.buffer);
  const readString = (ptr, len) => decoder.decode(bytes().subarray(ptr >>> 0, (ptr >>> 0) + len));
  const pass = (data) => {
    const ptr = wasm.__wbindgen_malloc(data.length, 1) >>> 0;
    bytes().set(data, ptr);
    return [ptr, data.length];
  };
  const passString = (s) => pass(encoder.encode(s));
  const takeRef = (idx) => {
    const value = wasm.__wbindgen_externrefs.get(idx);
    wasm.__externref_table_dealloc(idx);
    return value;
  };
  const asError = (v) => v instanceof Error ? v : new Error(String(v));
  const takeString = (ptr, len) => {
    try {
      return readString(ptr, len);
    } finally {
      wasm.__wbindgen_free(ptr, len, 1);
    }
  };
  const imports = {
    [IMPORT_MODULE]: {
      [names.error]: (ptr, len) => new Error(readString(ptr, len)),
      [names.stringGet]: (retptr, obj) => {
        const [ptr, len] = typeof obj === "string" ? passString(obj) : [0, 0];
        const view = new DataView(wasm.memory.buffer);
        view.setInt32(retptr + 4, len, true);
        view.setInt32(retptr, ptr, true);
      },
      [names.throw]: (ptr, len) => {
        throw new Error(readString(ptr, len));
      },
      [names.now]: () => performance.now(),
      [names.initTable]: () => {
        const table = wasm.__wbindgen_externrefs;
        const offset = table.grow(4);
        table.set(0, void 0);
        table.set(offset, void 0);
        table.set(offset + 1, null);
        table.set(offset + 2, true);
        table.set(offset + 3, false);
      }
    }
  };
  wasm = new (webAssembly()).Instance(module, imports).exports;
  wasm.__wbindgen_start();
  const created = wasm.secretverifier_new(...pass(modelBytes), ...pass(wordsBytes));
  if (created[2]) throw asError(takeRef(created[1]));
  let self = created[0];
  const live = () => {
    if (!self) throw new Error("the verifier was freed");
    return self;
  };
  const asJson = (x) => typeof x === "string" ? x : JSON.stringify(x);
  const call = (fn, arg) => {
    const ret = fn(live(), ...passString(asJson(arg)));
    if (ret[3]) throw asError(takeRef(ret[2]));
    return takeString(ret[0], ret[1]);
  };
  return {
    judge: (candidate) => JSON.parse(call(wasm.secretverifier_judge, candidate)),
    state: (candidate) => call(wasm.secretverifier_state, candidate),
    thresholds: () => JSON.parse(takeString(...wasm.secretverifier_thresholds(live()))),
    info: () => JSON.parse(takeString(...wasm.secretverifier_info(live()))),
    free: () => {
      if (self) wasm.__wbg_secretverifier_free(self, 0);
      self = 0;
    }
  };
}
var IMPORT_MODULE, STEMS;
var init_host = __esm({
  "src/verifier/host.ts"() {
    "use strict";
    IMPORT_MODULE = "./sky_web_bg.js";
    STEMS = [
      ["__wbg_Error_", "error"],
      ["__wbg___wbindgen_string_get_", "stringGet"],
      ["__wbg___wbindgen_throw_", "throw"],
      ["__wbg_now_", "now"]
    ];
  }
});

// src/verifier/verifier.ts
function asset(file, dir) {
  const read = readAsset(file, dir);
  if (!("bytes" in read)) throw new VerifierAssetError(file, read.state);
  return read.bytes;
}
function compileEngine(dir, force) {
  if (force !== "simd128") {
    const relaxed = asset("sky_web_relaxed_bg.wasm", dir);
    try {
      return { build: "relaxed-simd", module: compileModule(relaxed) };
    } catch (err) {
      if (force === "relaxed-simd") throw err;
    }
  }
  return { build: "simd128", module: compileModule(asset("sky_web_bg.wasm", dir)) };
}
function compileModule(bytes) {
  const api = webAssembly();
  return new api.Module(bytes);
}
function loadEngine(preset, opts = {}) {
  const model = asset("s6-secrets-verify-pico.gguf", opts.dir);
  const words = asset("dictionary.txt", opts.dir);
  const { build, module } = compileEngine(opts.dir, opts.force);
  const v = verifierFromModule(module, model, words);
  const tau = v.thresholds()[`tau_${preset}`];
  if (typeof tau !== "number" || !Number.isFinite(tau) || tau <= 0 || tau > 1) {
    v.free();
    throw new Error(`the model file has no usable tau_${preset}`);
  }
  return {
    build,
    tau,
    judge: (c) => {
      const p = v.judge(c).p_real;
      if (typeof p !== "number" || !Number.isFinite(p)) throw new Error("the engine answered no probability");
      return p;
    },
    state: (c) => v.state(c)
  };
}
function engineCandidate(record, path) {
  return path === void 0 ? { ...record } : { ...record, file: path };
}
var VERIFIER_BUDGET_MS, VERIFIER_MAX_CANDIDATES, VERIFIER_MAX_TEXT, GENERIC_KEYWORD_COST_LIMIT, VerifierAssetError, defaultLoader, VerifierSession;
var init_verifier = __esm({
  "src/verifier/verifier.ts"() {
    "use strict";
    init_allowlist();
    init_entropy();
    init_assets();
    init_common();
    init_common();
    init_generator();
    init_host();
    VERIFIER_BUDGET_MS = 750;
    VERIFIER_MAX_CANDIDATES = 200;
    VERIFIER_MAX_TEXT = 1024 * 1024;
    GENERIC_KEYWORD_COST_LIMIT = 5e7;
    VerifierAssetError = class extends Error {
      constructor(file, state) {
        super(`${file} is ${state}`);
        this.name = "VerifierAssetError";
      }
    };
    defaultLoader = (preset) => loadEngine(preset);
    VerifierSession = class {
      stats = {
        strings: 0,
        skippedStrings: {},
        candidates: 0,
        covered: 0,
        allowlisted: 0,
        judged: 0,
        accepted: 0,
        unjudged: 0,
        ms: 0
      };
      accepted = [];
      engine;
      stopped;
      budgetMs;
      maxCandidates;
      loader;
      started = performance.now();
      opts;
      constructor(opts) {
        this.opts = opts;
        this.budgetMs = opts.budgetMs ?? VERIFIER_BUDGET_MS;
        this.maxCandidates = opts.maxCandidates ?? VERIFIER_MAX_CANDIDATES;
        this.loader = opts.loader ?? defaultLoader;
        if (!opts.config.enabled) this.stopped = "off";
        else if (isDisabledRule(VERIFIER_RULE_ID, opts.allowlist)) this.stopped = `rule ${VERIFIER_RULE_ID} is allowlisted`;
      }
      /** Whether the verifier still runs in this event. */
      get active() {
        return this.stopped === void 0;
      }
      stop(why) {
        this.stopped ??= why;
        this.stats.stopped ??= why;
      }
      skipString(why) {
        this.stats.skippedStrings[why] = (this.stats.skippedStrings[why] ?? 0) + 1;
      }
      /**
       * The candidates of `text` the verifier accepts, as findings of
       * VERIFIER_RULE_ID, sorted by position. `covered` are the rule findings of
       * the same text: a candidate one of them overlaps is left to the rule.
       * Never throws: on any failure it returns what it accepted before it.
       */
      accept(text, covered) {
        if (this.stopped !== void 0 || text.length === 0) return [];
        const t0 = performance.now();
        const out = [];
        try {
          this.stats.strings++;
          const end = this.started + this.budgetMs;
          if (performance.now() >= end) {
            this.stop("budget");
            return out;
          }
          if (this.opts.earlySkip !== false && text.length > VERIFIER_MAX_TEXT) {
            this.skipString("too long");
            return out;
          }
          if (this.opts.earlySkip !== false && genericKeywordCost(text) > GENERIC_KEYWORD_COST_LIMIT) {
            this.skipString("generic-keyword bound");
            return out;
          }
          const records = candidateRecords(text, { reported: false, ...this.opts.allowlist ? { allowlist: this.opts.allowlist } : {} });
          this.stats.candidates += records.length;
          const todo = [];
          for (const r of records) {
            const span = { start: r.offset, end: r.offset + r.length };
            if (covered.some((f) => f.start < span.end && span.start < f.end)) this.stats.covered++;
            else if (isAllowedValue(r.value, this.opts.allowlist)) this.stats.allowlisted++;
            else todo.push(r);
          }
          if (todo.length === 0) return out;
          if (this.engine === void 0) {
            const l0 = performance.now();
            try {
              this.engine = this.loader(this.opts.config.threshold);
            } catch (err) {
              this.stop(err instanceof VerifierAssetError ? `assets: ${err.message}` : "engine failed to load");
              this.stats.unjudged += todo.length;
              return out;
            }
            this.stats.build = this.engine.build;
            this.stats.loadMs = performance.now() - l0;
          }
          for (let i = 0; i < todo.length; i++) {
            if (this.stats.judged >= this.maxCandidates || performance.now() >= end) {
              this.stop(this.stats.judged >= this.maxCandidates ? "candidate cap" : "budget");
              this.stats.unjudged += todo.length - i;
              break;
            }
            const r = todo[i];
            let p;
            try {
              p = this.engine.judge(engineCandidate(r, this.opts.path));
            } catch {
              this.stop("engine error");
              this.stats.unjudged += todo.length - i;
              break;
            }
            this.stats.judged++;
            if (!(p >= this.engine.tau)) continue;
            const finding2 = {
              ruleId: VERIFIER_RULE_ID,
              match: r.value,
              secret: r.value,
              start: r.offset,
              end: r.offset + r.length,
              entropy: shannonEntropy(r.value),
              line: r.line - 1
            };
            this.stats.accepted++;
            this.accepted.push({ finding: finding2, rule: r.rule, p });
            out.push(finding2);
          }
          return out;
        } catch {
          this.stop("internal error");
          return out;
        } finally {
          this.stats.ms += performance.now() - t0;
        }
      }
      /** One line for debug output: counts and times, never a value. */
      summary() {
        const s = this.stats;
        const parts = [
          `${s.strings} string(s)`,
          `${s.candidates} candidate(s)`,
          `${s.covered} left to a rule`,
          `${s.allowlisted} allowlisted`,
          `${s.judged} judged`,
          `${s.accepted} accepted`
        ];
        if (s.unjudged > 0) parts.push(`${s.unjudged} NOT judged (${s.stopped})`);
        else if (s.stopped !== void 0) parts.push(`stopped: ${s.stopped}`);
        const skipped = Object.entries(s.skippedStrings);
        if (skipped.length > 0) parts.push(`strings skipped: ${skipped.map(([k, n]) => `${n} ${k}`).join(", ")}`);
        if (s.build !== void 0) parts.push(`engine ${s.build}, loaded in ${s.loadMs.toFixed(1)} ms`);
        if (this.opts.path !== void 0) parts.push("with the file's path");
        parts.push(`verifier total ${s.ms.toFixed(1)} ms`);
        for (const a of this.accepted) parts.push(`accepted line ${a.finding.line + 1} (${a.rule}, p ${a.p.toFixed(3)})`);
        return parts.join("; ");
      }
      /** Writes the summary to the debug sink, if there is one and the verifier was on. */
      report() {
        if (this.opts.debug === void 0 || this.stats.stopped === "off" || this.stopped === "off") return;
        this.opts.debug(this.summary());
      }
    };
  }
});

// src/verifier/cli.ts
var cli_exports = {};
__export(cli_exports, {
  VERIFIER_NOTICE: () => VERIFIER_NOTICE,
  cmdVerifier: () => cmdVerifier,
  statusLine: () => statusLine,
  writeVerifierConfig: () => writeVerifierConfig
});
import { mkdirSync as mkdirSync11, readFileSync as readFileSync13 } from "fs";
import { join as join16 } from "path";
function statusLine(cfg) {
  if (cfg.invalid) return `verifier  !! the "verifier" entry of config.json is invalid (${cfg.invalid}) \u2014 the verifier is OFF
`;
  if (!cfg.enabled) return "verifier  off (experimental, opt-in: `secretgate verifier` for details)\n";
  const states = assetStates();
  const bad = states.filter((s) => s.state !== "verified");
  if (bad.length > 0)
    return `verifier  ON (threshold ${cfg.threshold}) but SKIPPED: ${bad.map((s) => `${s.pin.file} ${s.state}`).join(", ")} \u2014 run \`secretgate verifier fetch\`; the rules run as without it
`;
  const load = tryLoad(cfg.threshold);
  if ("error" in load)
    return `verifier  ON (threshold ${cfg.threshold}) but SKIPPED: the engine does not load here (${load.error}); the rules run as without it
`;
  return `verifier  ON (experimental), threshold ${cfg.threshold} (tau ${load.tau.toFixed(4)}), assets verified, engine ${load.build} build \u2014 redacts what it accepts as ${VERIFIER_RULE_ID}
`;
}
function tryLoad(preset) {
  try {
    const t0 = performance.now();
    const e = loadEngine(preset);
    return { build: e.build, tau: e.tau, ms: performance.now() - t0 };
  } catch (err) {
    return { error: err instanceof Error ? err.message.split("\n")[0] : String(err) };
  }
}
function configPath() {
  return join16(defaultVaultHome(), "config.json");
}
function writeVerifierConfig(value) {
  const path = configPath();
  mkdirSync11(defaultVaultHome(), { recursive: true, mode: 448 });
  let text;
  try {
    text = readFileSync13(path, "utf8");
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
    text = "";
  }
  if (text.trim() === "") text = "{}\n";
  const errors = [];
  const current = parse2(text, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length > 0) {
    const line = text.slice(0, errors[0].offset).split("\n").length;
    throw new Error(`${path} is not valid JSON (${printParseErrorCode(errors[0].error)} at line ${line}) \u2014 fix it by hand, nothing was written`);
  }
  if (current === null || typeof current !== "object" || Array.isArray(current)) throw new Error(`${path} must be a JSON object \u2014 nothing was written`);
  text = applyEdits(text, modify(text, ["verifier"], value, { formattingOptions: { insertSpaces: true, tabSize: 2, eol: "\n" } }));
  rewriteFileAtomic(path, text, 384);
}
async function cmdVerifier(args, io) {
  const [sub = "status", ...rest] = args;
  if (sub === "status" && rest.length === 0) return status(io);
  if (sub === "fetch" && rest.length === 0) {
    io.stdout(`secretgate: downloading the ${MODEL_NAME} data files, pinned at commit ${MODEL_COMMIT}, from ${ASSET_BASE_URL}
`);
    io.stdout(`secretgate: into ${assetDir()}
`);
    try {
      await fetchAssets((line) => io.stdout(`  ${line}
`));
    } catch (err) {
      io.stderr(`verifier fetch: ${err instanceof Error ? err.message : String(err)}
`);
      return 1;
    }
    io.stdout("secretgate: every file matches its pinned sha256.\n");
    if (!loadConfig().verifier.enabled) io.stdout("secretgate: the verifier is still off \u2014 `secretgate verifier on` switches it on.\n");
    return 0;
  }
  if (sub === "on") {
    let threshold = "f1";
    for (let i = 0; i < rest.length; i++) {
      const v = rest[i + 1];
      if (rest[i] === "--threshold" && v !== void 0 && THRESHOLD_PRESETS.includes(v)) {
        threshold = v;
        i++;
      } else {
        io.stderr(`verifier on: expected --threshold f1, f05 or f2
${USAGE}`);
        return 2;
      }
    }
    try {
      writeVerifierConfig({ enabled: true, threshold });
    } catch (err) {
      io.stderr(`verifier on: ${err instanceof Error ? err.message : String(err)}
`);
      return 2;
    }
    io.stdout(`secretgate: the verifier is ON (threshold ${threshold}), in ${configPath()}.
${VERIFIER_NOTICE}`);
    const missing = assetStates().filter((s) => s.state !== "verified");
    if (missing.length > 0) io.stdout("secretgate: its data files are not there yet: until `secretgate verifier fetch`, it is skipped.\n");
    return 0;
  }
  if (sub === "off" && rest.length === 0) {
    try {
      writeVerifierConfig({ enabled: false, threshold: loadConfig().verifier.threshold });
    } catch (err) {
      io.stderr(`verifier off: ${err instanceof Error ? err.message : String(err)}
`);
      return 2;
    }
    io.stdout("secretgate: the verifier is off. The rules are unchanged.\n");
    return 0;
  }
  io.stderr(USAGE);
  return 2;
}
function status(io) {
  const cfg = loadConfig().verifier;
  io.stdout(VERIFIER_NOTICE);
  io.stdout("\n");
  io.stdout(
    cfg.invalid ? `config    !! the "verifier" entry of ${configPath()} is invalid (${cfg.invalid}): the verifier is OFF
` : `config    ${cfg.enabled ? `ON, threshold ${cfg.threshold}` : "off"} (${configPath()})
`
  );
  io.stdout(`assets    ${assetDir()}
`);
  const states = assetStates();
  for (const s of states)
    io.stdout(`  ${s.state === "verified" ? "verified" : s.state.toUpperCase().padEnd(8)}  ${s.pin.file} (${s.pin.bytes} bytes, sha256 ${s.pin.sha256})
`);
  if (states.some((s) => s.state !== "verified")) {
    io.stdout("engine    not loaded: `secretgate verifier fetch` downloads the files\n");
  } else {
    const load = tryLoad(cfg.threshold);
    io.stdout(
      "error" in load ? `engine    !! does not load here: ${load.error}
` : `engine    the ${load.build} build loads (${load.ms.toFixed(0)} ms); tau_${cfg.threshold} ${load.tau}
`
    );
  }
  io.stdout(
    `budget    a child process per hook event, killed at ${VERIFIER_HARD_MS} ms (then the rules' result stands alone); inside it ${VERIFIER_BUDGET_MS} ms and ${VERIFIER_MAX_CANDIDATES} candidates, past which the rest is not judged (SECRETGATE_DEBUG=verifier says so)
`
  );
  io.stdout(`files     ${ASSETS.length} data files, pinned by sha256; the JavaScript that loads them is part of secretgate
`);
  return 0;
}
var RESULT_URL, USAGE, VERIFIER_NOTICE;
var init_cli = __esm({
  "src/verifier/cli.ts"() {
    "use strict";
    init_main();
    init_config2();
    init_fs_atomic();
    init_vault();
    init_assets();
    init_config();
    init_verifier();
    RESULT_URL = "https://github.com/maxgfr/skycmd/blob/main/BENCH.md#s6-secrets-verify-pico-s6-secrets-v2-a-verifier-of-rule-candidates-pre-registered-gate-failed";
    USAGE = `usage: secretgate verifier [status]           what is on, whether the assets are there and verified, which engine loads
       secretgate verifier fetch            download the four pinned data files (the only command that downloads)
       secretgate verifier on [--threshold f1|f05|f2]
       secretgate verifier off
`;
    VERIFIER_NOTICE = `EXPERIMENTAL. The verifier is the model ${MODEL_NAME}, which FAILED its pre-registered gate: on 221 real
test repositories (CredData) its line F1 is 0.856 against 0.733 for the best rule scanner, +0.123 where the gate
asked for +0.15; the system "rules or verifier" failed the same gate. It is published as a result, not as a
validated detector. Read docs/verifier.md and ${RESULT_URL}
`;
  }
});

// src/verifier/job.ts
var job_exports = {};
__export(job_exports, {
  cmdVerifierJob: () => cmdVerifierJob,
  runJob: () => runJob
});
function runJob(job, loader) {
  if (job?.v !== 1 || !Array.isArray(job.texts) || !Array.isArray(job.covered) || job.covered.length !== job.texts.length)
    throw new Error("not a verifier job");
  const session = new VerifierSession({
    config: { enabled: true, threshold: job.threshold },
    ...job.allowlist ? { allowlist: job.allowlist } : {},
    ...job.path !== void 0 ? { path: job.path } : {},
    ...loader ? { loader } : {},
    budgetMs: job.budgetMs ?? VERIFIER_BUDGET_MS,
    maxCandidates: job.maxCandidates ?? VERIFIER_MAX_CANDIDATES,
    ...job.earlySkip === false ? { earlySkip: false } : {}
  });
  const accepted = [];
  job.texts.forEach((text, i) => {
    const covered = job.covered[i].map(([start, end]) => ({ ruleId: "", match: "", secret: "", start, end, entropy: 0, line: 0 }));
    const before = session.accepted.length;
    session.accept(text, covered);
    for (const a of session.accepted.slice(before)) accepted.push({ i, start: a.finding.start, end: a.finding.end, rule: a.rule, p: a.p });
  });
  return { v: 1, accepted, stats: session.stats, summary: session.summary() };
}
async function cmdVerifierJob(read, write) {
  let job;
  try {
    job = JSON.parse(await read());
  } catch {
    return 2;
  }
  write(JSON.stringify(runJob(job)));
  return 0;
}
var init_job = __esm({
  "src/verifier/job.ts"() {
    "use strict";
    init_verifier();
  }
});

// src/cli.ts
init_config2();
import { execFileSync } from "child_process";
import { copyFileSync as copyFileSync5, existsSync as existsSync9, mkdirSync as mkdirSync12, mkdtempSync as mkdtempSync2, readFileSync as readFileSync14, readdirSync as readdirSync4, realpathSync as realpathSync5, rmSync as rmSync8, statSync as statSync6 } from "fs";
import { homedir as homedir8, tmpdir as tmpdir3 } from "os";
import { delimiter as delimiter3, dirname as dirname13, isAbsolute as isAbsolute6, join as join17, relative as relative5, resolve as resolve8 } from "path";
import { fileURLToPath as fileURLToPath2, pathToFileURL as pathToFileURL2 } from "url";

// src/scope.ts
init_allowlist();
init_paths();
init_shell_paths();
init_vault();
import { homedir as homedir5, tmpdir } from "os";
import { basename as basename3, dirname as dirname4, isAbsolute as isAbsolute3, join as join5, relative as relative2, resolve as resolve4, sep as sep2 } from "path";
var isOutside = (rel) => rel === ".." || rel.startsWith(`..${sep2}`) || rel.startsWith("../") || isAbsolute3(rel);
var toPosix = (p) => p.replaceAll("\\", "/");
function absolute(path, cwd) {
  return canonical(resolve4(cwd, expandHome(path)));
}
function relToRoot(scope, abs) {
  const rel = relative2(scope.root, abs);
  if (rel === "") return "";
  if (!isOutside(rel)) return toPosix(rel);
  if (!CASE_INSENSITIVE_FS) return void 0;
  const root = resolve4(scope.root).split(sep2).filter(Boolean);
  const parts = resolve4(abs).split(sep2).filter(Boolean);
  if (parts.length < root.length || !root.every((seg, i) => fold(seg) === fold(parts[i]))) return void 0;
  return parts.slice(root.length).join("/");
}
function selfAndAncestors(rel) {
  const parts = rel.split("/");
  return parts.map((_, i) => parts.slice(0, parts.length - i).join("/"));
}
var isAbsoluteGlob = (g) => g.startsWith("/") || g.startsWith("~");
function globMatchesPath(glob, rel, abs) {
  const g = toPosix(glob.replace(/^\.\//, ""));
  if (isAbsoluteGlob(g)) {
    const expanded = toPosix(canonicalGlobBase(expandHome(g)));
    const candidates = selfAndAncestors(toPosix(abs).replace(/^\//, "")).map((p) => `/${p}`);
    return candidates.some((c) => pathMatchesGlob(c, expanded, CASE_INSENSITIVE_FS));
  }
  if (rel === void 0) return false;
  if (rel === "") return g === "." || g === "**" || g === "";
  return selfAndAncestors(rel).some((c) => pathMatchesGlob(c, g, CASE_INSENSITIVE_FS));
}
function canonicalGlobBase(glob) {
  const idx = glob.search(/[*?[{]/);
  if (idx === -1) return canonical(glob);
  const base = glob.slice(0, idx);
  const cut = base.lastIndexOf("/");
  if (cut <= 0) return glob;
  return `${canonical(base.slice(0, cut))}${glob.slice(cut)}`;
}
function staticSegments(glob) {
  const out = [];
  for (const seg of toPosix(glob.replace(/^\.\//, "")).split("/")) {
    if (/[*?[{]/.test(seg) || seg === "") break;
    out.push(seg);
  }
  return out;
}
function describe(rel, abs) {
  return rel === void 0 ? abs : rel === "" ? "the project root" : rel;
}
var tempRoots;
function inTempDir(abs) {
  tempRoots ??= [...new Set([tmpdir(), "/tmp", "/var/tmp"].map((d) => canonical(d)))];
  return tempRoots.some((t) => covers(t, abs));
}
function pathOutOfScope(scope, path, cwd) {
  return outOfScope(scope, absolute(path, cwd));
}
function outOfScope(scope, abs) {
  const rel = relToRoot(scope, abs);
  const denied = scope.deny?.find((g) => globMatchesPath(g, rel, abs));
  if (denied) return `'${describe(rel, abs)}' matches scope.deny '${denied}'`;
  if (!scope.allow) return void 0;
  if (scope.allow.some((g) => globMatchesPath(g, rel, abs))) return void 0;
  if (rel === void 0 && scope.temp !== false && inTempDir(abs)) return void 0;
  return rel === void 0 ? `'${abs}' is outside the project root ${scope.root}` : `'${describe(rel, abs)}' is not in scope.allow`;
}
function leadsToAllowed(scope, abs) {
  if (!scope.allow) return true;
  const rel = relToRoot(scope, abs);
  return scope.allow.some((g) => {
    if (isAbsoluteGlob(g)) return covers(abs, globStaticDir(canonicalGlobBase(expandHome(g))));
    if (rel === void 0) return false;
    if (rel === "") return true;
    const prefix = staticSegments(g);
    const parts = rel.split("/");
    if (prefix.length < parts.length && toPosix(g).slice(prefix.join("/").length).replace(/^\//, "").startsWith("**")) {
      return parts.slice(0, prefix.length).every((p, i) => fold(p) === fold(prefix[i]));
    }
    return parts.length <= prefix.length && parts.every((p, i) => fold(p) === fold(prefix[i]));
  });
}
function denyBelow(scope, abs) {
  const rel = relToRoot(scope, abs);
  return scope.deny?.find((g) => {
    if (isAbsoluteGlob(g)) {
      const staticDir = globStaticDir(canonicalGlobBase(expandHome(g)));
      return covers(abs, staticDir) || covers(staticDir, abs);
    }
    if (rel === void 0) return false;
    const prefix = staticSegments(g);
    if (prefix.length === 0) return true;
    const parts = rel === "" ? [] : rel.split("/");
    const onPrefix = parts.length <= prefix.length && parts.every((p, i) => fold(p) === fold(prefix[i]));
    const hasRest = toPosix(g.replace(/^\.\//, "")).split("/").length > parts.length;
    if (onPrefix && (parts.length < prefix.length || hasRest)) return true;
    const rest = toPosix(g).split("/").slice(prefix.length);
    return parts.length > prefix.length && prefix.every((p, i) => fold(p) === fold(parts[i])) && rest.some((seg) => seg.includes("**"));
  });
}
function treeViolation(scope, dir) {
  const root = canonical(dir);
  let found;
  const result = walkTree(root, (full, e) => {
    const abs = e.isSymbolicLink() ? canonical(full) : full;
    const v = outOfScope(scope, abs);
    if (v && (!e.isDirectory() || !leadsToAllowed(scope, abs))) {
      found = v;
      return "stop";
    }
    return void 0;
  });
  if (result !== "overflow") return found;
  const below = denyBelow(scope, root);
  return outOfScope(scope, root) ?? (below ? `'${describe(relToRoot(scope, root), root)}' contains paths matching scope.deny '${below}'` : void 0);
}
function accessViolation(scope, path, cwd, kind) {
  const abs = absolute(path, cwd);
  if ((kind === "read" || kind === "list") && fold(basename3(abs)) === ".secretgate.json") return void 0;
  const out = pathOutOfScope(scope, path, cwd);
  if (kind === "read" || kind === "write") return out;
  if (kind === "list") {
    if (!out) return void 0;
    const rel = relToRoot(scope, abs);
    if (scope.deny?.some((g) => globMatchesPath(g, rel, abs))) return out;
    return leadsToAllowed(scope, abs) ? void 0 : out;
  }
  if (!isDirectory(abs)) return out;
  const v = treeViolation(scope, abs);
  return v ? `${v}, and it is below '${describe(relToRoot(scope, abs), abs)}'` : void 0;
}
var STATE_ENTRIES = ["config.json", "allowlist.json", "disabled.json", "sessions.json", "trusted.json", "vault.json", "salt", "bin", "stopped-sessions"];
function isSecretgateState(abs) {
  const home = defaultVaultHome();
  return STATE_ENTRIES.some((entry) => covers(join5(home, entry), abs));
}
var agentRoots;
function agentConfigRoots() {
  const home = homedir5();
  const key = [home, process.env.CODEX_HOME, process.env.XDG_CONFIG_HOME, process.env.OPENCODE_CONFIG_DIR].join("\0");
  if (agentRoots?.key !== key) {
    const roots = [process.env.CODEX_HOME ?? join5(home, ".codex"), join5(process.env.XDG_CONFIG_HOME ?? join5(home, ".config"), "opencode")];
    if (process.env.OPENCODE_CONFIG_DIR) roots.push(process.env.OPENCODE_CONFIG_DIR);
    agentRoots = { key, roots };
  }
  return agentRoots.roots;
}
function isPolicyFile(abs, projectRoot) {
  const name = fold(basename3(abs));
  if (name === ".secretgate.json" || name === "opencode.json" || name === "opencode.jsonc") return true;
  if (fold(basename3(dirname4(abs))) === ".claude" && /^settings(?:\.[\w-]+)?\.json$/.test(name)) return true;
  const roots = projectRoot ? [...agentConfigRoots(), join5(projectRoot, ".codex"), join5(projectRoot, ".opencode")] : agentConfigRoots();
  return isSecretgateState(abs) || roots.some((root) => covers(root, abs));
}
function isControlFile(scope, path, cwd) {
  return isPolicyFile(absolute(path, cwd), scope.root);
}
function controlViolation(scope, path, cwd) {
  return isControlFile(scope, path, cwd) ? `'${path}' configures secretgate or the agent and is read-only while a scope is active (edit it yourself outside the agent)` : void 0;
}
var SAFE_READERS = /* @__PURE__ */ new Set([
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "bat",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "jq",
  "wc",
  "ls",
  "stat",
  "file",
  "diff",
  "cmp",
  "nl",
  "tree",
  "fd",
  // In-place edits (`sed -i`, `awk -i inplace`) are classified as writes by
  // the analyser, so what reaches here as a read really is one.
  "sed",
  "awk",
  "gawk"
]);
var GIT_READ_ONLY = /^git (?:diff|show|log|blame|annotate|status|grep|ls-files|cat-file|whatchanged|shortlog|add|commit|check-ignore)$/;
function mayModify(ref) {
  return ref.kind === "write" || !(SAFE_READERS.has(ref.command) || GIT_READ_ONLY.test(ref.command));
}
function searchAdvice(scope, refused) {
  const refusedRel = relToRoot(scope, canonical(refused));
  const targets = [...new Set((scope.allow ?? []).map((g) => staticSegments(g).join("/")).filter((p) => p.length > 0 && p !== refusedRel))];
  const usable = targets.filter((t) => isDirectory(join5(scope.root, t)) && !treeViolation(scope, join5(scope.root, t)));
  if (usable.length > 0)
    return ` \u2014 point it at an in-scope directory explicitly (e.g. ${usable.slice(0, 3).map((t) => `${t}/`).join(", ")})`;
  return " \u2014 narrow it to files or subdirectories that are entirely in scope";
}
function shellViolation(scope, cwd, workdir, analysis) {
  const base = workdir ? resolve4(cwd, expandHome(workdir)) : cwd;
  if (workdir) {
    const v = accessViolation(scope, base, cwd, "list");
    if (v) return `working directory ${v}`;
  }
  if (analysis.commands.some((argv) => secretgateInvocation(argv) === "uninstall")) return "uninstalling secretgate is not allowed while a scope is active";
  if (scope.bash === "strict" && analysis.dynamic.length > 0) {
    return `scope.bash is "strict" and this command uses ${analysis.dynamic.slice(0, 3).join(", ")}, which cannot be checked statically \u2014 spell the paths out`;
  }
  if (analysis.unknownCwd) return "this command changes to a directory that cannot be resolved statically, so its relative paths cannot be checked";
  for (const ref of analysis.refs) {
    const v = refViolation(scope, ref, base);
    if (v) return v;
  }
  return void 0;
}
function refViolation(scope, ref, cwd) {
  if (isControlFile(scope, ref.path, cwd) && mayModify(ref)) {
    return `'${ref.raw}' configures secretgate or the agent and is read-only while a scope is active (edit it yourself outside the agent)`;
  }
  if (!ref.explicit) return void 0;
  const strict = scope.bash === "strict";
  let kind;
  if (ref.kind === "exec") {
    if (/^secretgate(?:-opencode)?\.mjs$/.test(basename3(ref.path))) return void 0;
    if (!strict)
      return scope.deny?.some((g) => globMatchesPath(g, relToRoot(scope, absolute(ref.path, cwd)), absolute(ref.path, cwd))) ? pathOutOfScope(scope, ref.path, cwd) : void 0;
    kind = "read";
  } else if (ref.kind === "read" && isDirectory(absolute(ref.path, cwd))) {
    kind = strict ? "search" : "list";
  } else kind = ref.kind;
  const v = accessViolation(scope, ref.path, cwd, kind);
  if (!v) return void 0;
  if (kind === "search")
    return `\`${ref.command}\` would read everything under ${ref.raw === "." ? "the working directory" : `'${ref.raw}'`}: ${v}${searchAdvice(scope, ref.path)}`;
  return v;
}
function searchRootOf(call, cwd) {
  const root = resolve4(cwd, expandHome(call.searchRoot ?? "."));
  const pattern = call.pattern ? expandHome(call.pattern) : "";
  if (!/[*?[{]/.test(pattern) || !pattern.slice(0, pattern.search(/[*?[{]/)).includes("/")) return root;
  return resolve4(root, globStaticDir(pattern) || "/");
}
function toolCallScopeViolation(scopes, call, cwd, analysis) {
  if (scopes.length === 0) return void 0;
  const shell = call.kind === "shell" && call.command !== void 0 ? analysis ?? analyzeShell(call.command, { cwd: call.workdir ? resolve4(cwd, expandHome(call.workdir)) : cwd }) : void 0;
  for (const scope of scopes) {
    const v = oneScope(scope, call, cwd, shell);
    if (v) return `secretgate scope (${scope.file}): ${v}.`;
  }
  return void 0;
}
function oneScope(scope, call, cwd, shell) {
  switch (call.kind) {
    case "read":
      for (const p of call.paths) {
        const v = accessViolation(scope, p, cwd, isDirectory(absolute(p, cwd)) ? "list" : "read");
        if (v) return v;
      }
      return void 0;
    case "write":
    case "patch":
      for (const p of call.paths) {
        const v = controlViolation(scope, p, cwd) ?? accessViolation(scope, p, cwd, "write");
        if (v) return v;
      }
      return void 0;
    case "list":
      for (const p of call.paths.length > 0 ? call.paths : ["."]) {
        const v = accessViolation(scope, p, cwd, "list");
        if (v) return v;
      }
      return void 0;
    case "search": {
      const root = searchRootOf(call, cwd);
      return accessViolation(scope, root, cwd, "list");
    }
    case "shell":
      return call.command === void 0 || !shell ? void 0 : shellViolation(scope, cwd, call.workdir, shell);
    default:
      for (const p of call.paths) {
        const abs = resolve4(cwd, expandHome(p));
        if (!exists(abs)) continue;
        const v = accessViolation(scope, p, cwd, isDirectory(abs) ? "list" : "read");
        if (v) return v;
      }
      return void 0;
  }
}
function entryOutOfScope(scopes, abs, cwd) {
  const kind = isDirectory(abs) ? "list" : "read";
  return scopes.some((s) => accessViolation(s, abs, cwd, kind) !== void 0);
}
var lineMemo;
function pathOfLine(line, cwd) {
  const key = `${cwd}\0${line}`;
  if (lineMemo?.has(key)) return lineMemo.get(key);
  const found = findPathOfLine(line, cwd);
  lineMemo?.set(key, found);
  return found;
}
function findPathOfLine(line, cwd) {
  const trimmed = line.trim().replace(/^[-*]\s+/, "");
  if (trimmed === "" || trimmed === "--" || trimmed.length > 4096) return void 0;
  const cuts = [trimmed.length];
  for (const m of trimmed.matchAll(/:|-(?=\d+-)/g)) {
    cuts.push(m.index);
    if (cuts.length > 64) break;
  }
  for (const cut of cuts.sort((a, b) => b - a)) {
    const candidate = trimmed.slice(0, cut).trim();
    if (!candidate) continue;
    const abs = resolve4(cwd, expandHome(candidate));
    if (exists(abs)) return abs;
  }
  return void 0;
}
function lineOutOfScope(scopes, line, cwd) {
  const abs = pathOfLine(line, cwd);
  return abs === void 0 ? void 0 : entryOutOfScope(scopes, abs, cwd);
}
function filterTree(scopes, lines, cwd) {
  const head = lines.findIndex((l) => l.trim() !== "");
  if (head === -1) return void 0;
  const rootText = lines[head].trim().replace(/^[-*]\s+/, "");
  if (!isAbsolute3(rootText) || !isDirectory(rootText)) return void 0;
  const kept = lines.slice(0, head + 1);
  const stack = [{ indent: lines[head].search(/\S/), path: rootText }];
  let dropBelow;
  for (const line of lines.slice(head + 1)) {
    if (line.trim() === "") {
      kept.push(line);
      continue;
    }
    const indent = line.search(/\S/);
    if (dropBelow !== void 0 && indent > dropBelow) continue;
    dropBelow = void 0;
    while (stack.length > 1 && stack[stack.length - 1].indent >= indent) stack.pop();
    const name = line.trim().replace(/^[-*]\s+/, "").replace(/\/$/, "");
    const path = isAbsolute3(name) ? name : join5(stack[stack.length - 1].path, name);
    if (exists(path) && entryOutOfScope(scopes, path, cwd)) {
      dropBelow = indent;
      continue;
    }
    kept.push(line);
    stack.push({ indent, path });
  }
  return kept;
}
function searchTextCounts(text, cwd) {
  let matches = 0;
  const files = /* @__PURE__ */ new Set();
  for (const line of text.split("\n")) {
    if (/^\s+Line \d+:/.test(line)) matches++;
    else if (!/^\s/.test(line)) {
      const abs = pathOfLine(line, cwd);
      if (abs === void 0) continue;
      files.add(abs);
      if (/:\d+:/.test(line)) matches++;
    }
  }
  return { matches, files: files.size };
}
function restateCounts(lines, cwd) {
  const { matches, files } = searchTextCounts(lines.join("\n"), cwd);
  const out = [];
  for (const line of lines) {
    const header = /^Found \d+ (matches|files?)\b(.*)$/.exec(line);
    if (header) {
      if (header[2].trim() !== "") continue;
      if (header[1] === "matches") out.push(matches > 0 ? `Found ${matches} matches` : "No matches found");
      else out.push(files > 0 ? `Found ${files} ${files === 1 ? "file" : "files"}` : "No files found");
      continue;
    }
    out.push(line.replace(/^\(Results are truncated: showing first \d+ /, `(Results are truncated: showing first ${matches > 0 ? matches : files} `));
  }
  return out;
}
function filterSearchText(scopes, text, cwd) {
  const lines = text.split("\n");
  const tree = filterTree(scopes, lines, cwd);
  if (tree) return tree.join("\n");
  let dropping = false;
  const kept = [];
  for (const line of lines) {
    const indented = /^\s/.test(line) && line.trim() !== "";
    if (!indented) {
      const out = lineOutOfScope(scopes, line, cwd);
      dropping = out === true;
    }
    if (!dropping) kept.push(line);
  }
  return (kept.length < lines.length ? restateCounts(kept, cwd) : kept).join("\n");
}
function filterSearchOutput(scopes, value, cwd) {
  if (scopes.length === 0) return { value, changed: false };
  if (lineMemo) return filterValue(scopes, value, cwd);
  lineMemo = /* @__PURE__ */ new Map();
  try {
    return withPathCache(() => filterValue(scopes, value, cwd));
  } finally {
    lineMemo = void 0;
  }
}
function filterValue(scopes, value, cwd) {
  if (typeof value === "string") {
    const filtered = filterSearchText(scopes, value, cwd);
    return { value: filtered, changed: filtered !== value };
  }
  if (Array.isArray(value)) {
    let changed = false;
    const next = [];
    for (const item of value) {
      const whole = typeof item === "string" ? resolve4(cwd, expandHome(item)) : void 0;
      const out = whole !== void 0 && exists(whole) ? entryOutOfScope(scopes, whole, cwd) : typeof item === "string" && lineOutOfScope(scopes, item, cwd) === true;
      if (out) {
        changed = true;
        continue;
      }
      const r = filterValue(scopes, item, cwd);
      changed ||= r.changed;
      next.push(r.value);
    }
    return { value: next, changed };
  }
  if (value && typeof value === "object") {
    let changed = false;
    const next = {};
    for (const [k, v] of Object.entries(value)) {
      const r = filterValue(scopes, v, cwd);
      changed ||= r.changed;
      next[k] = r.value;
    }
    if (changed && Array.isArray(next.filenames) && typeof next.numFiles === "number") next.numFiles = next.filenames.length;
    return { value: changed ? next : value, changed };
  }
  return { value, changed: false };
}
function promptMentions(prompt, cwd) {
  const out = [];
  for (const m of prompt.matchAll(/(?:^|[\s(])@("[^"]+"|[^\s,;)'"`]+)/g)) {
    const raw = m[1].replace(/^"|"$/g, "").replace(/[.:]+$/, "");
    const explicit = raw.startsWith("/") || raw.startsWith("~") || raw.startsWith("./") || raw.startsWith("../");
    const abs = resolve4(cwd, expandHome(raw.replace(/#L?\d+(?:-\d+)?$/, "")));
    if (!explicit && !exists(abs)) continue;
    if (!explicit && !raw.includes("/") && isDirectory(abs)) continue;
    out.push({ raw, abs });
  }
  return out;
}
function promptScopeViolation(scopes, prompt, cwd) {
  if (scopes.length === 0) return void 0;
  for (const { raw, abs } of promptMentions(prompt, cwd)) {
    for (const scope of scopes) {
      const v = accessViolation(scope, abs, cwd, isDirectory(abs) ? "list" : "read");
      if (v) return `secretgate scope (${scope.file}): @${raw} \u2014 ${v}. Mention an in-scope file instead.`;
    }
  }
  return void 0;
}
function describeScope(scope) {
  return [
    `root   ${scope.root}${sep2}`,
    `allow  ${scope.allow ? scope.allow.join(", ") : "(everything under the root)"}`,
    `deny   ${scope.deny?.length ? scope.deny.join(", ") : "(none)"}`,
    `bash   ${scope.bash}`
  ];
}

// src/disable.ts
init_fs_atomic();
init_paths();
init_vault();
import { mkdirSync as mkdirSync3, readFileSync as readFileSync4 } from "fs";
import { join as join6 } from "path";
var NOT_DISABLED = { disabled: false };
var SESSION_INDEX_MAX = 20;
var DEFAULT_DISABLE_MINUTES = 60;
var MAX_DISABLE_MINUTES = 1440;
function disablePath() {
  return join6(defaultVaultHome(), "disabled.json");
}
function sessionIndexPath() {
  return join6(defaultVaultHome(), "sessions.json");
}
function writeFileAtomic2(path, content, mode) {
  mkdirSync3(defaultVaultHome(), { recursive: true, mode: 448 });
  writeFileAtomic(path, content, mode);
}
function readJson(path) {
  try {
    return JSON.parse(readFileSync4(path, "utf8"));
  } catch {
    return void 0;
  }
}
function emptyDisableFile() {
  return { version: 1, sessions: {}, paths: {} };
}
function readDisableFile() {
  const parsed = readJson(disablePath());
  if (parsed?.version !== 1) return emptyDisableFile();
  return {
    version: 1,
    sessions: isRecord(parsed.sessions) ? parsed.sessions : {},
    paths: isRecord(parsed.paths) ? parsed.paths : {}
  };
}
function isRecord(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function isLive(entry, now) {
  if (!entry) return false;
  if (entry.ceiling !== void 0) {
    const ceiling = Date.parse(String(entry.ceiling));
    if (!Number.isFinite(ceiling) || ceiling <= now) return false;
  }
  if (entry.until === null) return true;
  const until = Date.parse(String(entry.until));
  return Number.isFinite(until) && until > now;
}
function prune(file, now) {
  const keepPaths = Object.fromEntries(Object.entries(file.paths).filter(([, e]) => isLive(e, now)));
  const live = liveSessionIds();
  const keepSessions = Object.fromEntries(Object.entries(file.sessions).filter(([id, e]) => isLive(e, now) && !(e.lifetime === true && !live.has(id))));
  return { version: 1, sessions: keepSessions, paths: keepPaths };
}
function liveSessionIds() {
  return new Set(Object.keys(readSessionIndex()));
}
function envDisabled() {
  const raw = (process.env.SECRETGATE_DISABLE ?? "").trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
}
function disableState(ctx = {}) {
  if (envDisabled()) return { disabled: true, scope: "env" };
  const now = Date.now();
  const file = readDisableFile();
  if (ctx.sessionId) {
    const entry = file.sessions[ctx.sessionId];
    if (isLive(entry, now))
      return {
        disabled: true,
        scope: "session",
        until: entry?.until ?? void 0,
        target: ctx.sessionId,
        ...entry?.lifetime ? { lifetime: true } : {},
        ...entry?.liftScope ? { includesScope: true } : {}
      };
  }
  if (ctx.cwd) {
    for (const [dir, entry] of Object.entries(file.paths)) {
      if (isLive(entry, now) && covers(dir, ctx.cwd))
        return { disabled: true, scope: "path", until: entry.until ?? void 0, target: dir, ...entry.liftScope ? { includesScope: true } : {} };
    }
  }
  return NOT_DISABLED;
}
function activePauses() {
  const file = prune(readDisableFile(), Date.now());
  return [
    ...Object.entries(file.sessions).map(([target, e]) => ({ scope: "session", target, until: e.until, lifetime: e.lifetime === true })),
    ...Object.entries(file.paths).map(([target, e]) => ({ scope: "path", target, until: e.until }))
  ];
}
function addPause(req) {
  const now = Date.now();
  const file = prune(readDisableFile(), now);
  const lifetime = req.scope === "session" && req.lifetime === true;
  const until = lifetime || req.minutes === null ? null : new Date(now + Math.min(req.minutes, MAX_DISABLE_MINUTES) * 6e4).toISOString();
  const entry = req.scope === "session" && req.cwd ? { until, cwd: req.cwd } : { until };
  if (req.liftScope) entry.liftScope = true;
  if (lifetime) {
    entry.lifetime = true;
    entry.ceiling = new Date(now + MAX_DISABLE_MINUTES * 6e4).toISOString();
  }
  file[req.scope === "session" ? "sessions" : "paths"][req.target] = entry;
  writeFileAtomic2(disablePath(), JSON.stringify(file, null, 2), 384);
  return until;
}
function removePause(scope, target) {
  const file = prune(readDisableFile(), Date.now());
  const bucket = file[scope === "session" ? "sessions" : "paths"];
  const keys = scope === "path" ? Object.keys(bucket).filter((d) => covers(d, target)) : target in bucket ? [target] : [];
  for (const key of keys) delete bucket[key];
  writeFileAtomic2(disablePath(), JSON.stringify(file, null, 2), 384);
  return keys;
}
function clearPauses() {
  const before = activePauses().length;
  writeFileAtomic2(disablePath(), JSON.stringify(emptyDisableFile(), null, 2), 384);
  return before;
}
function readSessionIndex() {
  const parsed = readJson(sessionIndexPath());
  if (parsed?.version !== 1 || !isRecord(parsed.sessions)) return {};
  return parsed.sessions;
}
var bySeqDesc = (a, b) => (b[1]?.seq ?? 0) - (a[1]?.seq ?? 0);
function recordSession(sessionId, cwd) {
  if (!sessionId || !cwd) return;
  try {
    const sessions = readSessionIndex();
    const maxSeq = Math.max(0, ...Object.values(sessions).map((e) => e?.seq ?? 0));
    if (sessions[sessionId]?.cwd === cwd && sessions[sessionId]?.seq === maxSeq) return;
    const nextSeq = maxSeq + 1;
    sessions[sessionId] = { cwd, lastSeen: (/* @__PURE__ */ new Date()).toISOString(), seq: nextSeq };
    const trimmed = Object.entries(sessions).sort(bySeqDesc).slice(0, SESSION_INDEX_MAX);
    writeFileAtomic2(sessionIndexPath(), JSON.stringify({ version: 1, sessions: Object.fromEntries(trimmed) }, null, 2), 384);
  } catch {
  }
}
function sessionForCwd(cwd) {
  return Object.entries(readSessionIndex()).filter(([, e]) => typeof e?.cwd === "string" && covers(e.cwd, cwd)).sort(bySeqDesc)[0]?.[0];
}
function currentSession(cwd) {
  return process.env.CLAUDE_CODE_SESSION_ID?.trim() || sessionForCwd(cwd);
}
function describeDisable(state) {
  if (!state.disabled) return "";
  const where = state.scope === "env" ? "SECRETGATE_DISABLE is set for this process" : state.scope === "session" ? `session ${state.target} is paused` : `directory ${state.target} is paused`;
  const alsoScope = state.includesScope ? " (project scope lifted too)" : "";
  const when = state.until ? ` until ${state.until}` : state.lifetime ? " until the session ends (24 h at most)" : state.scope === "env" ? "" : " until re-enabled";
  return `${where}${when}${alsoScope}`;
}

// src/cli.ts
init_allowlist();
init_entropy();

// src/engine/gitleaks-bin.ts
import { spawn } from "child_process";
import { existsSync as existsSync2, mkdtempSync, readFileSync as readFileSync5, rmSync as rmSync2 } from "fs";
import { tmpdir as tmpdir2 } from "os";
import { delimiter, join as join7 } from "path";
var cachedPath;
function gitleaksPath() {
  if (cachedPath !== void 0) return cachedPath;
  const exe = process.platform === "win32" ? "gitleaks.exe" : "gitleaks";
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (dir && existsSync2(join7(dir, exe))) {
      cachedPath = join7(dir, exe);
      return cachedPath;
    }
  }
  cachedPath = null;
  return null;
}
var LEAK_EXIT = 99;
function scanWithGitleaks(text, opts = {}) {
  const bin = opts.bin ?? gitleaksPath();
  if (!bin) return Promise.resolve([]);
  const dir = mkdtempSync(join7(tmpdir2(), "secretgate-gl-"));
  const report = join7(dir, "report.json");
  return new Promise((resolve9, reject) => {
    const child = spawn(bin, ["stdin", "--no-banner", "--exit-code", String(LEAK_EXIT), "--report-format", "json", "--report-path", report], {
      stdio: ["pipe", "ignore", "pipe"],
      timeout: opts.timeoutMs ?? 1e4
    });
    let stderr = "";
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    child.on("error", (err) => {
      rmSync2(dir, { recursive: true, force: true });
      reject(err);
    });
    child.on("close", (code) => {
      try {
        if (code === 0) {
          resolve9([]);
          return;
        }
        if (code !== LEAK_EXIT) {
          reject(new Error(`gitleaks exited ${code}: ${stderr.slice(0, 500)}`));
          return;
        }
        const raw = JSON.parse(readFileSync5(report, "utf8"));
        resolve9(
          raw.map((f) => ({
            ruleId: f.RuleID,
            secret: f.Secret,
            ...typeof f.StartLine === "number" && f.StartLine > 0 ? { startLine: f.StartLine } : {}
          }))
        );
      } catch (err) {
        reject(err);
      } finally {
        rmSync2(dir, { recursive: true, force: true });
      }
    });
    child.stdin.on("error", () => {
    });
    child.stdin.end(text);
  });
}

// src/engine/scanner.ts
init_allowlist();
init_entropy();

// src/engine/luhn.ts
function luhnValid(input, options = {}) {
  const s = options.stripSeparators ? input.replace(/[ -]/g, "") : input;
  if (s.length === 0 || !/^\d+$/.test(s)) return false;
  let sum = 0;
  let double = false;
  for (let i = s.length - 1; i >= 0; i--) {
    let digit = s.charCodeAt(i) - 48;
    if (double) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    double = !double;
  }
  return sum % 10 === 0;
}

// src/engine/pragma.ts
var SAME_LINE = /pragma:\s*allowlist\s+secret|gitleaks:allow/;
var NEXT_LINE = /pragma:\s*allowlist\s+nextline\s+secret/;
function pragmaAllowedLines(text) {
  const allowed = /* @__PURE__ */ new Set();
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (NEXT_LINE.test(line)) {
      allowed.add(i + 1);
    } else if (SAME_LINE.test(line)) {
      allowed.add(i);
    }
  }
  return allowed;
}

// src/engine/rules.gen.ts
var RULES = [
  {
    "id": "1password-secret-key",
    "regex": {
      "source": "\\bA3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\\b",
      "flags": ""
    },
    "keywords": [
      "a3-"
    ],
    "entropy": 3.8
  },
  {
    "id": "1password-service-account-token",
    "regex": {
      "source": "ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}",
      "flags": ""
    },
    "keywords": [
      "ops_"
    ],
    "entropy": 4
  },
  {
    "id": "adafruit-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:adafruit)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "adafruit"
    ]
  },
  {
    "id": "adobe-client-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:adobe)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "adobe"
    ],
    "entropy": 2
  },
  {
    "id": "adobe-client-secret",
    "regex": {
      "source": `\\b(p8e-[a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "p8e-"
    ],
    "entropy": 2
  },
  {
    "id": "age-secret-key",
    "regex": {
      "source": "AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}",
      "flags": ""
    },
    "keywords": [
      "age-secret-key-1"
    ]
  },
  {
    "id": "airtable-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:airtable)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{17})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "airtable"
    ]
  },
  {
    "id": "airtable-personnal-access-token",
    "regex": {
      "source": "\\b(pat[[:alnum:]]{14}\\.[a-f0-9]{64})\\b",
      "flags": ""
    },
    "keywords": [
      "airtable"
    ]
  },
  {
    "id": "algolia-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:algolia)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "algolia"
    ]
  },
  {
    "id": "alibaba-access-key-id",
    "regex": {
      "source": `\\b(LTAI[a-z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "ltai"
    ],
    "entropy": 2
  },
  {
    "id": "alibaba-secret-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:alibaba)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{30})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "alibaba"
    ],
    "entropy": 2
  },
  {
    "id": "anthropic-admin-api-key",
    "regex": {
      "source": `\\b(sk-ant-admin01-[a-zA-Z0-9_\\-]{93}AA)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "sk-ant-admin01"
    ]
  },
  {
    "id": "anthropic-api-key",
    "regex": {
      "source": `\\b(sk-ant-api03-[a-zA-Z0-9_\\-]{93}AA)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "sk-ant-api03"
    ]
  },
  {
    "id": "artifactory-api-key",
    "regex": {
      "source": "\\bAKCp[A-Za-z0-9]{69}\\b",
      "flags": ""
    },
    "keywords": [
      "akcp"
    ],
    "entropy": 4.5
  },
  {
    "id": "artifactory-reference-token",
    "regex": {
      "source": "\\bcmVmd[A-Za-z0-9]{59}\\b",
      "flags": ""
    },
    "keywords": [
      "cmvmd"
    ],
    "entropy": 4.5
  },
  {
    "id": "asana-client-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:asana)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "asana"
    ]
  },
  {
    "id": "asana-client-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:asana)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "asana"
    ]
  },
  {
    "id": "atlassian-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:(?:ATLASSIAN|[Aa]tlassian)|(?:CONFLUENCE|[Cc]onfluence)|(?:JIRA|[Jj]ira))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{20}[a-f0-9]{4})(?:[\\x60'"\\s;]|\\\\[nr]|$)|\\b(ATATT3[A-Za-z0-9_\\-=]{186})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "atlassian",
      "confluence",
      "jira",
      "atatt3"
    ],
    "entropy": 3.5
  },
  {
    "id": "authress-service-client-access-key",
    "regex": {
      "source": `\\b((?:sc|ext|scauth|authress)_[a-z0-9]{5,30}\\.[a-z0-9]{4,6}\\.(?:acc)[_-][a-z0-9-]{10,32}\\.[a-z0-9+/_=-]{30,120})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sc_",
      "ext_",
      "scauth_",
      "authress_"
    ],
    "entropy": 2
  },
  {
    "id": "aws-access-token",
    "regex": {
      "source": "\\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\\b",
      "flags": ""
    },
    "keywords": [
      "a3t",
      "akia",
      "asia",
      "abia",
      "acca"
    ],
    "entropy": 3,
    "allowlists": [
      {
        "regexes": [
          {
            "source": ".+EXAMPLE$",
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "aws-amazon-bedrock-api-key-long-lived",
    "regex": {
      "source": `\\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "absk"
    ],
    "entropy": 3
  },
  {
    "id": "aws-amazon-bedrock-api-key-short-lived",
    "regex": {
      "source": "bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t",
      "flags": ""
    },
    "keywords": [
      "bedrock-api-key-"
    ],
    "entropy": 3
  },
  {
    "id": "azure-ad-client-secret",
    "regex": {
      "source": `(?:^|[\\\\'"\\x60\\s>=:(,)])([a-zA-Z0-9_~.]{3}\\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\\\'"\\x60\\s<),])`,
      "flags": ""
    },
    "keywords": [
      "q~"
    ],
    "entropy": 3
  },
  {
    "id": "beamer-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:beamer)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(b_[a-z0-9=_\\-]{44})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "beamer"
    ]
  },
  {
    "id": "bitbucket-client-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:bitbucket)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "bitbucket"
    ]
  },
  {
    "id": "bitbucket-client-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:bitbucket)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "bitbucket"
    ]
  },
  {
    "id": "bittrex-access-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:bittrex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "bittrex"
    ]
  },
  {
    "id": "bittrex-secret-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:bittrex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "bittrex"
    ]
  },
  {
    "id": "cisco-meraki-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:(?:[Mm]eraki|MERAKI))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "meraki"
    ],
    "entropy": 3
  },
  {
    "id": "clickhouse-cloud-api-secret-key",
    "regex": {
      "source": "\\b(4b1d[A-Za-z0-9]{38})\\b",
      "flags": ""
    },
    "keywords": [
      "4b1d"
    ],
    "entropy": 3
  },
  {
    "id": "clojars-api-token",
    "regex": {
      "source": "CLOJARS_[a-z0-9]{60}",
      "flags": "i"
    },
    "keywords": [
      "clojars_"
    ],
    "entropy": 2
  },
  {
    "id": "cloudflare-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:cloudflare)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "cloudflare"
    ],
    "entropy": 2
  },
  {
    "id": "cloudflare-global-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:cloudflare)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{37})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "cloudflare"
    ],
    "entropy": 2
  },
  {
    "id": "cloudflare-origin-ca-key",
    "regex": {
      "source": `\\b(v1\\.0-[a-f0-9]{24}-[a-f0-9]{146})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "cloudflare",
      "v1.0-"
    ],
    "entropy": 2
  },
  {
    "id": "codecov-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:codecov)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "codecov"
    ]
  },
  {
    "id": "cohere-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:cohere|CO_API_KEY)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-zA-Z0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "cohere",
      "co_api_key"
    ],
    "entropy": 4
  },
  {
    "id": "coinbase-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:coinbase)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "coinbase"
    ]
  },
  {
    "id": "confluent-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:confluent)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "confluent"
    ]
  },
  {
    "id": "confluent-secret-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:confluent)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "confluent"
    ]
  },
  {
    "id": "contentful-delivery-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:contentful)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{43})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "contentful"
    ]
  },
  {
    "id": "curl-auth-header",
    "regex": {
      "source": `\\bcurl\\b(?:.*?|.*?(?:[\\r\\n]{1,2}.*?){1,5})[ \\t\\n\\r](?:-H|--header)(?:=|[ \\t]{0,5})(?:"(?:Authorization:[ \\t]{0,5}(?:Basic[ \\t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \\t]([\\w=~@.+/-]{8,})|([\\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \\t]{0,5}([\\w=~@.+/-]{8,}))"|'(?:Authorization:[ \\t]{0,5}(?:Basic[ \\t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \\t]([\\w=~@.+/-]{8,})|([\\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \\t]{0,5}([\\w=~@.+/-]{8,}))')(?:\\B|\\s|$)`,
      "flags": "i"
    },
    "keywords": [
      "curl"
    ],
    "entropy": 2.75
  },
  {
    "id": "curl-auth-user",
    "regex": {
      "source": `\\bcurl\\b(?:.*|.*(?:[\\r\\n]{1,2}.*){1,5})[ \\t\\n\\r](?:-u|--user)(?:=|[ \\t]{0,5})("(:[^"]{3,}|[^:"]{3,}:|[^:"]{3,}:[^"]{3,})"|'([^:']{3,}:[^']{3,})'|((?:"[^"]{3,}"|'[^']{3,}'|[\\w$@.-]+):(?:"[^"]{3,}"|'[^']{3,}'|[\\w\${}@.-]+)))(?:\\s|$)`,
      "flags": ""
    },
    "keywords": [
      "curl"
    ],
    "entropy": 2,
    "allowlists": [
      {
        "regexes": [
          {
            "source": "[^:]+:(?:change(?:it|me)|pass(?:word)?|pwd|test|token|\\*+|x+)",
            "flags": ""
          },
          {
            "source": `['"]?<[^>]+>['"]?:['"]?<[^>]+>|<[^:]+:[^>]+>['"]?`,
            "flags": ""
          },
          {
            "source": "[^:]+:\\[[^]]+]",
            "flags": ""
          },
          {
            "source": `['"]?[^:]+['"]?:['"]?\\$(?:\\d|\\w+|\\{(?:\\d|\\w+)})['"]?`,
            "flags": ""
          },
          {
            "source": "\\$\\([^)]+\\):\\$\\([^)]+\\)",
            "flags": ""
          },
          {
            "source": `['"]?\\$?{{[^}]+}}['"]?:['"]?\\$?{{[^}]+}}['"]?`,
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "databricks-api-token",
    "regex": {
      "source": `\\b(dapi[a-f0-9]{32}(?:-\\d)?)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "dapi"
    ],
    "entropy": 3
  },
  {
    "id": "datadog-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:datadog)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "datadog"
    ]
  },
  {
    "id": "defined-networking-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:dnkey)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(dnkey-[a-z0-9=_\\-]{26}-[a-z0-9=_\\-]{52})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "dnkey"
    ]
  },
  {
    "id": "digitalocean-access-token",
    "regex": {
      "source": `\\b(doo_v1_[a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "doo_v1_"
    ],
    "entropy": 3
  },
  {
    "id": "digitalocean-pat",
    "regex": {
      "source": `\\b(dop_v1_[a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "dop_v1_"
    ],
    "entropy": 3
  },
  {
    "id": "digitalocean-refresh-token",
    "regex": {
      "source": `\\b(dor_v1_[a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "dor_v1_"
    ]
  },
  {
    "id": "discord-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:discord)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "discord"
    ]
  },
  {
    "id": "discord-client-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:discord)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9]{18})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "discord"
    ],
    "entropy": 2
  },
  {
    "id": "discord-client-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:discord)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "discord"
    ],
    "entropy": 2
  },
  {
    "id": "doppler-api-token",
    "regex": {
      "source": "dp\\.pt\\.[a-z0-9]{43}",
      "flags": "i"
    },
    "keywords": [
      "dp.pt."
    ],
    "entropy": 2
  },
  {
    "id": "droneci-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:droneci)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "droneci"
    ]
  },
  {
    "id": "dropbox-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{15})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "dropbox"
    ]
  },
  {
    "id": "dropbox-long-lived-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\\-_=]{43})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "dropbox"
    ]
  },
  {
    "id": "dropbox-short-lived-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(sl\\.[a-z0-9\\-=_]{135})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "dropbox"
    ]
  },
  {
    "id": "duffel-api-token",
    "regex": {
      "source": "duffel_(?:test|live)_[a-z0-9_\\-=]{43}",
      "flags": "i"
    },
    "keywords": [
      "duffel_"
    ],
    "entropy": 2
  },
  {
    "id": "dynatrace-api-token",
    "regex": {
      "source": "dt0c01\\.[a-z0-9]{24}\\.[a-z0-9]{64}",
      "flags": "i"
    },
    "keywords": [
      "dt0c01."
    ],
    "entropy": 4
  },
  {
    "id": "easypost-api-token",
    "regex": {
      "source": "\\bEZAK[a-z0-9]{54}\\b",
      "flags": "i"
    },
    "keywords": [
      "ezak"
    ],
    "entropy": 2
  },
  {
    "id": "easypost-test-api-token",
    "regex": {
      "source": "\\bEZTK[a-z0-9]{54}\\b",
      "flags": "i"
    },
    "keywords": [
      "eztk"
    ],
    "entropy": 2
  },
  {
    "id": "etsy-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:(?:ETSY|[Ee]tsy))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{24})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "etsy"
    ],
    "entropy": 3
  },
  {
    "id": "facebook-access-token",
    "regex": {
      "source": `\\b(\\d{15,16}(\\||%)[0-9a-z\\-_]{27,40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "facebook"
    ],
    "entropy": 3
  },
  {
    "id": "facebook-page-access-token",
    "regex": {
      "source": `\\b(EAA[MC][a-z0-9]{100,})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "eaam",
      "eaac"
    ],
    "entropy": 4
  },
  {
    "id": "facebook-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:facebook)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "facebook"
    ],
    "entropy": 3
  },
  {
    "id": "fastly-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:fastly)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "fastly"
    ]
  },
  {
    "id": "finicity-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:finicity)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "finicity"
    ]
  },
  {
    "id": "finicity-client-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:finicity)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "finicity"
    ]
  },
  {
    "id": "finnhub-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:finnhub)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "finnhub"
    ]
  },
  {
    "id": "flickr-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:flickr)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "flickr"
    ]
  },
  {
    "id": "flutterwave-encryption-key",
    "regex": {
      "source": "FLWSECK_TEST-[a-h0-9]{12}",
      "flags": "i"
    },
    "keywords": [
      "flwseck_test"
    ],
    "entropy": 2
  },
  {
    "id": "flutterwave-public-key",
    "regex": {
      "source": "FLWPUBK_TEST-[a-h0-9]{32}-X",
      "flags": "i"
    },
    "keywords": [
      "flwpubk_test"
    ],
    "entropy": 2
  },
  {
    "id": "flutterwave-secret-key",
    "regex": {
      "source": "FLWSECK_TEST-[a-h0-9]{32}-X",
      "flags": "i"
    },
    "keywords": [
      "flwseck_test"
    ],
    "entropy": 2
  },
  {
    "id": "flyio-access-token",
    "regex": {
      "source": `\\b((?:fo1_[\\w-]{43}|fm1[ar]_[a-zA-Z0-9+\\/]{100,}={0,3}|fm2_[a-zA-Z0-9+\\/]{100,}={0,3}))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "fo1_",
      "fm1",
      "fm2_"
    ],
    "entropy": 4
  },
  {
    "id": "frameio-api-token",
    "regex": {
      "source": "fio-u-[a-z0-9\\-_=]{64}",
      "flags": "i"
    },
    "keywords": [
      "fio-u-"
    ]
  },
  {
    "id": "freemius-secret-key",
    "regex": {
      "source": `["']secret_key["']\\s*=>\\s*["'](sk_[\\S]{29})["']`,
      "flags": "i"
    },
    "keywords": [
      "secret_key"
    ],
    "scopePath": {
      "source": "\\.php$",
      "flags": "i"
    }
  },
  {
    "id": "freshbooks-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:freshbooks)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "freshbooks"
    ]
  },
  {
    "id": "gcp-api-key",
    "regex": {
      "source": `\\b(AIza[\\w-]{35})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "aiza"
    ],
    "entropy": 4,
    "allowlists": [
      {
        "regexes": [
          {
            "source": "AIzaSyabcdefghijklmnopqrstuvwxyz1234567",
            "flags": ""
          },
          {
            "source": "AIzaSyAnLA7NfeLquW1tJFpx_eQCxoX-oo6YyIs",
            "flags": ""
          },
          {
            "source": "AIzaSyCkEhVjf3pduRDt6d1yKOMitrUEke8agEM",
            "flags": ""
          },
          {
            "source": "AIzaSyDMAScliyLx7F0NPDEJi1QmyCgHIAODrlU",
            "flags": ""
          },
          {
            "source": "AIzaSyD3asb-2pEZVqMkmL6M9N6nHZRR_znhrh0",
            "flags": ""
          },
          {
            "source": "AIzayDNSXIbFmlXbIE6mCzDLQAqITYefhixbX4A",
            "flags": ""
          },
          {
            "source": "AIzaSyAdOS2zB6NCsk1pCdZ4-P6GBdi_UUPwX7c",
            "flags": ""
          },
          {
            "source": "AIzaSyASWm6HmTMdYWpgMnjRBjxcQ9CKctWmLd4",
            "flags": ""
          },
          {
            "source": "AIzaSyANUvH9H9BsUccjsu2pCmEkOPjjaXeDQgY",
            "flags": ""
          },
          {
            "source": "AIzaSyA5_iVawFQ8ABuTZNUdcwERLJv_a_p4wtM",
            "flags": ""
          },
          {
            "source": "AIzaSyA4UrcGxgwQFTfaI3no3t7Lt1sjmdnP5sQ",
            "flags": ""
          },
          {
            "source": "AIzaSyDSb51JiIcB6OJpwwMicseKRhhrOq1cS7g",
            "flags": ""
          },
          {
            "source": "AIzaSyBF2RrAIm4a0mO64EShQfqfd2AFnzAvvuU",
            "flags": ""
          },
          {
            "source": "AIzaSyBcE-OOIbhjyR83gm4r2MFCu4MJmprNXsw",
            "flags": ""
          },
          {
            "source": "AIzaSyB8qGxt4ec15vitgn44duC5ucxaOi4FmqE",
            "flags": ""
          },
          {
            "source": "AIzaSyA8vmApnrHNFE0bApF4hoZ11srVL_n0nvY",
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "generic-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:access|auth|(?:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([\\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "access",
      "api",
      "auth",
      "key",
      "credential",
      "creds",
      "passwd",
      "password",
      "secret",
      "token"
    ],
    "entropy": 3.5,
    "allowlists": [
      {
        "regexes": [
          {
            "source": "^[a-zA-Z_.-]+$",
            "flags": ""
          }
        ]
      },
      {
        "regexTarget": "match",
        "regexes": [
          {
            "source": "(?:access(?:ibility|or)|access[_.-]?id|random[_.-]?access|api[_.-]?(?:id|name|version)|rapid|capital|[a-z0-9-]*?api[a-z0-9-]*?:jar:|author|X-MS-Exchange-Organization-Auth|Authentication-Results|(?:credentials?[_.-]?id|withCredentials)|(?:bucket|foreign|hot|idx|natural|primary|pub(?:lic)?|schema|sequence)[_.-]?key|(?:turkey)|key[_.-]?(?:alias|board|code|frame|id|length|mesh|name|pair|press(?:ed)?|ring|selector|signature|size|stone|storetype|word|up|down|left|right)|key[_.-]?vault[_.-]?(?:id|name)|keyVaultToStoreSecrets|key(?:store|tab)[_.-]?(?:file|path)|issuerkeyhash|(?:[DdMm]onkey|[DM]ONKEY)|keying|(?:secret)[_.-]?(?:length|name|size)|UserSecretsId|(?:csrf)[_.-]?token|(?:io\\.jsonwebtoken[ \\t]?:[ \\t]?[\\w-]+)|(?:api|credentials|token)[_.-]?(?:endpoint|ur[il])|public[_.-]?token|(?:key|token)[_.-]?file|(?:(?:[A-Z_]+=\\n[A-Z_]+=|[a-z_]+=\\n[a-z_]+=)(?:\\n|$))|(?:(?:[A-Z.]+=\\n[A-Z.]+=|[a-z.]+=\\n[a-z.]+=)(?:\\n|$)))",
            "flags": "i"
          }
        ],
        "stopwords": [
          "000000",
          "6fe4476ee5a1832882e326b506d14126",
          "_ec2_",
          "aaaaaa",
          "about",
          "abstract",
          "academy",
          "acces",
          "account",
          "act-",
          "act.",
          "act_",
          "action",
          "active",
          "actively",
          "activity",
          "adapter",
          "add-",
          "add-on",
          "add.",
          "add_",
          "addon",
          "addres",
          "admin",
          "adobe",
          "advanced",
          "adventure",
          "agent",
          "agile",
          "air-",
          "air.",
          "air_",
          "ajax",
          "akka",
          "alert",
          "alfred",
          "algorithm",
          "all-",
          "all.",
          "all_",
          "alloy",
          "alpha",
          "amazon",
          "amqp",
          "analysi",
          "analytic",
          "analyzer",
          "android",
          "angular",
          "angularj",
          "animate",
          "animation",
          "another",
          "ansible",
          "answer",
          "ant-",
          "ant.",
          "ant_",
          "any-",
          "any.",
          "any_",
          "apache",
          "app-",
          "app.",
          "app_",
          "apple",
          "arch",
          "archive",
          "archived",
          "arduino",
          "array",
          "art-",
          "art.",
          "art_",
          "article",
          "asp-",
          "asp.",
          "asp_",
          "asset",
          "async",
          "atom",
          "attention",
          "audio",
          "audit",
          "aura",
          "auth",
          "author",
          "authorize",
          "auto",
          "automated",
          "automatic",
          "awesome",
          "aws_",
          "azure",
          "back",
          "backbone",
          "backend",
          "backup",
          "bar-",
          "bar.",
          "bar_",
          "base",
          "based",
          "bash",
          "basic",
          "batch",
          "been",
          "beer",
          "behavior",
          "being",
          "benchmark",
          "best",
          "beta",
          "better",
          "big-",
          "big.",
          "big_",
          "binary",
          "binding",
          "bit-",
          "bit.",
          "bit_",
          "bitcoin",
          "block",
          "blog",
          "board",
          "book",
          "bookmark",
          "boost",
          "boot",
          "bootstrap",
          "bosh",
          "bot-",
          "bot.",
          "bot_",
          "bower",
          "box-",
          "box.",
          "box_",
          "boxen",
          "bracket",
          "branch",
          "bridge",
          "browser",
          "brunch",
          "buffer",
          "bug-",
          "bug.",
          "bug_",
          "build",
          "builder",
          "building",
          "buildout",
          "buildpack",
          "built",
          "bundle",
          "busines",
          "but-",
          "but.",
          "but_",
          "button",
          "cache",
          "caching",
          "cakephp",
          "calendar",
          "call",
          "camera",
          "campfire",
          "can-",
          "can.",
          "can_",
          "canva",
          "captcha",
          "capture",
          "card",
          "carousel",
          "case",
          "cassandra",
          "cat-",
          "cat.",
          "cat_",
          "category",
          "center",
          "cento",
          "challenge",
          "change",
          "changelog",
          "channel",
          "chart",
          "chat",
          "cheat",
          "check",
          "checker",
          "chef",
          "ches",
          "chinese",
          "chosen",
          "chrome",
          "ckeditor",
          "clas",
          "classe",
          "classic",
          "clean",
          "cli-",
          "cli.",
          "cli_",
          "client",
          "clojure",
          "clone",
          "closure",
          "cloud",
          "club",
          "cluster",
          "cms-",
          "cms_",
          "coco",
          "code",
          "coding",
          "coffee",
          "color",
          "combination",
          "combo",
          "command",
          "commander",
          "comment",
          "commit",
          "common",
          "community",
          "compas",
          "compiler",
          "complete",
          "component",
          "composer",
          "computer",
          "computing",
          "con-",
          "con.",
          "con_",
          "concept",
          "conf",
          "config",
          "connect",
          "connector",
          "console",
          "contact",
          "container",
          "contao",
          "content",
          "contest",
          "context",
          "control",
          "convert",
          "converter",
          "conway'",
          "cookbook",
          "cookie",
          "cool",
          "copy",
          "cordova",
          "core",
          "couchbase",
          "couchdb",
          "countdown",
          "counter",
          "course",
          "craft",
          "crawler",
          "create",
          "creating",
          "creator",
          "credential",
          "crm-",
          "crm.",
          "crm_",
          "cros",
          "crud",
          "csv-",
          "csv.",
          "csv_",
          "cube",
          "cucumber",
          "cuda",
          "current",
          "currently",
          "custom",
          "daemon",
          "dark",
          "dart",
          "dash",
          "dashboard",
          "data",
          "database",
          "date",
          "day-",
          "day.",
          "day_",
          "dead",
          "debian",
          "debug",
          "debugger",
          "deck",
          "define",
          "del-",
          "del.",
          "del_",
          "delete",
          "demo",
          "deploy",
          "design",
          "designer",
          "desktop",
          "detection",
          "detector",
          "dev-",
          "dev.",
          "dev_",
          "develop",
          "developer",
          "device",
          "devise",
          "diff",
          "digital",
          "directive",
          "directory",
          "discovery",
          "display",
          "django",
          "dns-",
          "dns_",
          "doc-",
          "doc.",
          "doc_",
          "docker",
          "docpad",
          "doctrine",
          "document",
          "doe-",
          "doe.",
          "doe_",
          "dojo",
          "dom-",
          "dom.",
          "dom_",
          "domain",
          "don't",
          "done",
          "dot-",
          "dot.",
          "dot_",
          "dotfile",
          "download",
          "draft",
          "drag",
          "drill",
          "drive",
          "driven",
          "driver",
          "drop",
          "dropbox",
          "drupal",
          "dsl-",
          "dsl.",
          "dsl_",
          "dynamic",
          "easy",
          "ecdsa",
          "eclipse",
          "edit",
          "editing",
          "edition",
          "editor",
          "element",
          "emac",
          "email",
          "embed",
          "embedded",
          "ember",
          "emitter",
          "emulator",
          "encoding",
          "endpoint",
          "engine",
          "english",
          "enhanced",
          "entity",
          "entry",
          "env_",
          "episode",
          "erlang",
          "error",
          "espresso",
          "event",
          "evented",
          "example",
          "exchange",
          "exercise",
          "experiment",
          "expire",
          "exploit",
          "explorer",
          "export",
          "exporter",
          "expres",
          "ext-",
          "ext.",
          "ext_",
          "extended",
          "extension",
          "external",
          "extra",
          "extractor",
          "fabric",
          "facebook",
          "factory",
          "fake",
          "fast",
          "feature",
          "feed",
          "fewfwef",
          "ffmpeg",
          "field",
          "file",
          "filter",
          "find",
          "finder",
          "firefox",
          "firmware",
          "first",
          "fish",
          "fix-",
          "fix_",
          "flash",
          "flask",
          "flat",
          "flex",
          "flexible",
          "flickr",
          "flow",
          "fluent",
          "fluentd",
          "fluid",
          "folder",
          "font",
          "force",
          "foreman",
          "fork",
          "form",
          "format",
          "formatter",
          "forum",
          "foundry",
          "framework",
          "free",
          "friend",
          "friendly",
          "front-end",
          "frontend",
          "ftp-",
          "ftp.",
          "ftp_",
          "fuel",
          "full",
          "fun-",
          "fun.",
          "fun_",
          "func",
          "future",
          "gaia",
          "gallery",
          "game",
          "gateway",
          "gem-",
          "gem.",
          "gem_",
          "gen-",
          "gen.",
          "gen_",
          "general",
          "generator",
          "generic",
          "genetic",
          "get-",
          "get.",
          "get_",
          "getenv",
          "getting",
          "ghost",
          "gist",
          "git-",
          "git.",
          "git_",
          "github",
          "gitignore",
          "gitlab",
          "glas",
          "gmail",
          "gnome",
          "gnu-",
          "gnu.",
          "gnu_",
          "goal",
          "golang",
          "gollum",
          "good",
          "google",
          "gpu-",
          "gpu.",
          "gpu_",
          "gradle",
          "grail",
          "graph",
          "graphic",
          "great",
          "grid",
          "groovy",
          "group",
          "grunt",
          "guard",
          "gui-",
          "gui.",
          "gui_",
          "guide",
          "guideline",
          "gulp",
          "gwt-",
          "gwt.",
          "gwt_",
          "hack",
          "hackathon",
          "hacker",
          "hacking",
          "hadoop",
          "haml",
          "handler",
          "hardware",
          "has-",
          "has_",
          "hash",
          "haskell",
          "have",
          "haxe",
          "hello",
          "help",
          "helper",
          "here",
          "hero",
          "heroku",
          "high",
          "hipchat",
          "history",
          "home",
          "homebrew",
          "homepage",
          "hook",
          "host",
          "hosting",
          "hot-",
          "hot.",
          "hot_",
          "house",
          "how-",
          "how.",
          "how_",
          "html",
          "http",
          "hub-",
          "hub.",
          "hub_",
          "hubot",
          "human",
          "icon",
          "ide-",
          "ide.",
          "ide_",
          "idea",
          "identity",
          "idiomatic",
          "image",
          "impact",
          "import",
          "important",
          "importer",
          "impres",
          "index",
          "infinite",
          "info",
          "injection",
          "inline",
          "input",
          "inside",
          "inspector",
          "instagram",
          "install",
          "installer",
          "instant",
          "intellij",
          "interface",
          "internet",
          "interview",
          "into",
          "intro",
          "ionic",
          "iphone",
          "ipython",
          "irc-",
          "irc_",
          "iso-",
          "iso.",
          "iso_",
          "issue",
          "jade",
          "jasmine",
          "java",
          "jbos",
          "jekyll",
          "jenkin",
          "jetbrains",
          "job-",
          "job.",
          "job_",
          "joomla",
          "jpa-",
          "jpa.",
          "jpa_",
          "jquery",
          "json",
          "just",
          "kafka",
          "karma",
          "kata",
          "kernel",
          "keyboard",
          "kindle",
          "kit-",
          "kit.",
          "kit_",
          "kitchen",
          "knife",
          "koan",
          "kohana",
          "lab-",
          "lab.",
          "lab_",
          "lambda",
          "lamp",
          "language",
          "laravel",
          "last",
          "latest",
          "latex",
          "launcher",
          "layer",
          "layout",
          "lazy",
          "ldap",
          "leaflet",
          "league",
          "learn",
          "learning",
          "led-",
          "led.",
          "led_",
          "leetcode",
          "les-",
          "les.",
          "les_",
          "level",
          "leveldb",
          "lib-",
          "lib.",
          "lib_",
          "librarie",
          "library",
          "license",
          "life",
          "liferay",
          "light",
          "lightbox",
          "like",
          "line",
          "link",
          "linked",
          "linkedin",
          "linux",
          "lisp",
          "list",
          "lite",
          "little",
          "load",
          "loader",
          "local",
          "location",
          "lock",
          "log-",
          "log.",
          "log_",
          "logger",
          "logging",
          "logic",
          "login",
          "logstash",
          "longer",
          "look",
          "love",
          "lua-",
          "lua.",
          "lua_",
          "mac-",
          "mac.",
          "mac_",
          "machine",
          "made",
          "magento",
          "magic",
          "mail",
          "make",
          "maker",
          "making",
          "man-",
          "man.",
          "man_",
          "manage",
          "manager",
          "manifest",
          "manual",
          "map-",
          "map.",
          "map_",
          "mapper",
          "mapping",
          "markdown",
          "markup",
          "master",
          "math",
          "matrix",
          "maven",
          "md5",
          "mean",
          "media",
          "mediawiki",
          "meetup",
          "memcached",
          "memory",
          "menu",
          "merchant",
          "message",
          "messaging",
          "meta",
          "metadata",
          "meteor",
          "method",
          "metric",
          "micro",
          "middleman",
          "migration",
          "minecraft",
          "miner",
          "mini",
          "minimal",
          "mirror",
          "mit-",
          "mit.",
          "mit_",
          "mobile",
          "mocha",
          "mock",
          "mod-",
          "mod.",
          "mod_",
          "mode",
          "model",
          "modern",
          "modular",
          "module",
          "modx",
          "money",
          "mongo",
          "mongodb",
          "mongoid",
          "mongoose",
          "monitor",
          "monkey",
          "more",
          "motion",
          "moved",
          "movie",
          "mozilla",
          "mqtt",
          "mule",
          "multi",
          "multiple",
          "music",
          "mustache",
          "mvc-",
          "mvc.",
          "mvc_",
          "mysql",
          "nagio",
          "name",
          "native",
          "need",
          "neo-",
          "neo.",
          "neo_",
          "nest",
          "nested",
          "net-",
          "net.",
          "net_",
          "nette",
          "network",
          "new-",
          "new.",
          "new_",
          "next",
          "nginx",
          "ninja",
          "nlp-",
          "nlp.",
          "nlp_",
          "node",
          "nodej",
          "nosql",
          "not-",
          "not.",
          "not_",
          "note",
          "notebook",
          "notepad",
          "notice",
          "notifier",
          "now-",
          "now.",
          "now_",
          "number",
          "oauth",
          "object",
          "objective",
          "obsolete",
          "ocaml",
          "octopres",
          "official",
          "old-",
          "old.",
          "old_",
          "onboard",
          "online",
          "only",
          "open",
          "opencv",
          "opengl",
          "openshift",
          "openwrt",
          "option",
          "oracle",
          "org-",
          "org.",
          "org_",
          "origin",
          "original",
          "orm-",
          "orm.",
          "orm_",
          "osx-",
          "osx_",
          "our-",
          "our.",
          "our_",
          "out-",
          "out.",
          "out_",
          "output",
          "over",
          "overview",
          "own-",
          "own.",
          "own_",
          "pack",
          "package",
          "packet",
          "page",
          "panel",
          "paper",
          "paperclip",
          "para",
          "parallax",
          "parallel",
          "parse",
          "parser",
          "parsing",
          "particle",
          "party",
          "password",
          "patch",
          "path",
          "pattern",
          "payment",
          "paypal",
          "pdf-",
          "pdf.",
          "pdf_",
          "pebble",
          "people",
          "perl",
          "personal",
          "phalcon",
          "phoenix",
          "phone",
          "phonegap",
          "photo",
          "php-",
          "php.",
          "php_",
          "physic",
          "picker",
          "pipeline",
          "platform",
          "play",
          "player",
          "please",
          "plu-",
          "plu.",
          "plu_",
          "plug-in",
          "plugin",
          "plupload",
          "png-",
          "png.",
          "png_",
          "poker",
          "polyfill",
          "polymer",
          "pool",
          "pop-",
          "pop.",
          "pop_",
          "popcorn",
          "popup",
          "port",
          "portable",
          "portal",
          "portfolio",
          "post",
          "power",
          "powered",
          "powerful",
          "prelude",
          "pretty",
          "preview",
          "principle",
          "print",
          "pro-",
          "pro.",
          "pro_",
          "problem",
          "proc",
          "product",
          "profile",
          "profiler",
          "program",
          "progres",
          "project",
          "protocol",
          "prototype",
          "provider",
          "proxy",
          "public",
          "pull",
          "puppet",
          "pure",
          "purpose",
          "push",
          "pusher",
          "pyramid",
          "python",
          "quality",
          "query",
          "queue",
          "quick",
          "rabbitmq",
          "rack",
          "radio",
          "rail",
          "railscast",
          "random",
          "range",
          "raspberry",
          "rdf-",
          "rdf.",
          "rdf_",
          "react",
          "reactive",
          "read",
          "reader",
          "readme",
          "ready",
          "real",
          "real-time",
          "reality",
          "realtime",
          "recipe",
          "recorder",
          "red-",
          "red.",
          "red_",
          "reddit",
          "redi",
          "redmine",
          "reference",
          "refinery",
          "refresh",
          "registry",
          "related",
          "release",
          "remote",
          "rendering",
          "repo",
          "report",
          "request",
          "require",
          "required",
          "requirej",
          "research",
          "resource",
          "response",
          "resque",
          "rest",
          "restful",
          "resume",
          "reveal",
          "reverse",
          "review",
          "riak",
          "rich",
          "right",
          "ring",
          "robot",
          "role",
          "room",
          "router",
          "routing",
          "rpc-",
          "rpc.",
          "rpc_",
          "rpg-",
          "rpg.",
          "rpg_",
          "rspec",
          "ruby-",
          "ruby.",
          "ruby_",
          "rule",
          "run-",
          "run.",
          "run_",
          "runner",
          "running",
          "runtime",
          "rust",
          "rvm-",
          "rvm.",
          "rvm_",
          "salt",
          "sample",
          "sandbox",
          "sas-",
          "sas.",
          "sas_",
          "sbt-",
          "sbt.",
          "sbt_",
          "scala",
          "scalable",
          "scanner",
          "schema",
          "scheme",
          "school",
          "science",
          "scraper",
          "scratch",
          "screen",
          "script",
          "scroll",
          "scs-",
          "scs.",
          "scs_",
          "sdk-",
          "sdk.",
          "sdk_",
          "sdl-",
          "sdl.",
          "sdl_",
          "search",
          "secure",
          "security",
          "see-",
          "see.",
          "see_",
          "seed",
          "select",
          "selector",
          "selenium",
          "semantic",
          "sencha",
          "send",
          "sentiment",
          "serie",
          "server",
          "service",
          "session",
          "set-",
          "set.",
          "set_",
          "setting",
          "setup",
          "sha1",
          "sha2",
          "sha256",
          "share",
          "shared",
          "sharing",
          "sheet",
          "shell",
          "shield",
          "shipping",
          "shop",
          "shopify",
          "shortener",
          "should",
          "show",
          "showcase",
          "side",
          "silex",
          "simple",
          "simulator",
          "single",
          "site",
          "skeleton",
          "sketch",
          "skin",
          "slack",
          "slide",
          "slider",
          "slim",
          "small",
          "smart",
          "smtp",
          "snake",
          "snapshot",
          "snippet",
          "soap",
          "social",
          "socket",
          "software",
          "solarized",
          "solr",
          "solution",
          "solver",
          "some",
          "soon",
          "source",
          "space",
          "spark",
          "spatial",
          "spec",
          "sphinx",
          "spine",
          "spotify",
          "spree",
          "spring",
          "sprite",
          "sql-",
          "sql.",
          "sql_",
          "sqlite",
          "ssh-",
          "ssh.",
          "ssh_",
          "stack",
          "staging",
          "standard",
          "stanford",
          "start",
          "started",
          "starter",
          "startup",
          "stat",
          "statamic",
          "state",
          "static",
          "statistic",
          "statsd",
          "statu",
          "steam",
          "step",
          "still",
          "stm-",
          "stm.",
          "stm_",
          "storage",
          "store",
          "storm",
          "story",
          "strategy",
          "stream",
          "streaming",
          "string",
          "stripe",
          "structure",
          "studio",
          "study",
          "stuff",
          "style",
          "sublime",
          "sugar",
          "suite",
          "summary",
          "super",
          "support",
          "supported",
          "svg-",
          "svg.",
          "svg_",
          "svn-",
          "svn.",
          "svn_",
          "swagger",
          "swift",
          "switch",
          "switcher",
          "symfony",
          "symphony",
          "sync",
          "synopsi",
          "syntax",
          "system",
          "tab-",
          "tab.",
          "tab_",
          "table",
          "tag-",
          "tag.",
          "tag_",
          "talk",
          "target",
          "task",
          "tcp-",
          "tcp.",
          "tcp_",
          "tdd-",
          "tdd.",
          "tdd_",
          "team",
          "tech",
          "template",
          "term",
          "terminal",
          "testing",
          "tetri",
          "text",
          "textmate",
          "theme",
          "theory",
          "three",
          "thrift",
          "time",
          "timeline",
          "timer",
          "tiny",
          "tinymce",
          "tip-",
          "tip.",
          "tip_",
          "title",
          "todo",
          "todomvc",
          "token",
          "tool",
          "toolbox",
          "toolkit",
          "top-",
          "top.",
          "top_",
          "tornado",
          "touch",
          "tower",
          "tracker",
          "tracking",
          "traffic",
          "training",
          "transfer",
          "translate",
          "transport",
          "tree",
          "trello",
          "try-",
          "try.",
          "try_",
          "tumblr",
          "tut-",
          "tut.",
          "tut_",
          "tutorial",
          "tweet",
          "twig",
          "twitter",
          "type",
          "typo",
          "ubuntu",
          "uiview",
          "ultimate",
          "under",
          "unit",
          "unity",
          "universal",
          "unix",
          "update",
          "updated",
          "upgrade",
          "upload",
          "uploader",
          "uri-",
          "uri.",
          "uri_",
          "url-",
          "url.",
          "url_",
          "usage",
          "usb-",
          "usb.",
          "usb_",
          "use-",
          "use.",
          "use_",
          "used",
          "useful",
          "user",
          "using",
          "util",
          "utilitie",
          "utility",
          "vagrant",
          "validator",
          "value",
          "variou",
          "varnish",
          "version",
          "via-",
          "via.",
          "via_",
          "video",
          "view",
          "viewer",
          "vim-",
          "vim.",
          "vim_",
          "vimrc",
          "virtual",
          "vision",
          "visual",
          "vpn",
          "want",
          "warning",
          "watch",
          "watcher",
          "wave",
          "way-",
          "way.",
          "way_",
          "weather",
          "web-",
          "web_",
          "webapp",
          "webgl",
          "webhook",
          "webkit",
          "webrtc",
          "website",
          "websocket",
          "welcome",
          "what",
          "what'",
          "when",
          "where",
          "which",
          "why-",
          "why.",
          "why_",
          "widget",
          "wifi",
          "wiki",
          "win-",
          "win.",
          "win_",
          "window",
          "wip-",
          "wip.",
          "wip_",
          "within",
          "without",
          "wizard",
          "word",
          "wordpres",
          "work",
          "worker",
          "workflow",
          "working",
          "workshop",
          "world",
          "wrapper",
          "write",
          "writer",
          "writing",
          "written",
          "www-",
          "www.",
          "www_",
          "xamarin",
          "xcode",
          "xml-",
          "xml.",
          "xml_",
          "xmpp",
          "xxxxxx",
          "yahoo",
          "yaml",
          "yandex",
          "yeoman",
          "yet-",
          "yet.",
          "yet_",
          "yii-",
          "yii.",
          "yii_",
          "youtube",
          "yui-",
          "yui.",
          "yui_",
          "zend",
          "zero",
          "zip-",
          "zip.",
          "zip_",
          "zsh-",
          "zsh.",
          "zsh_"
        ]
      },
      {
        "regexTarget": "line",
        "regexes": [
          {
            "source": "--mount=type=secret,",
            "flags": ""
          },
          {
            "source": `import[ \\t]+{[ \\t\\w,]+}[ \\t]+from[ \\t]+['"][^'"]+['"]`,
            "flags": ""
          }
        ]
      },
      {
        "condition": "AND",
        "regexTarget": "line",
        "regexes": [
          {
            "source": 'LICENSE[^=]*=\\s*"[^"]+',
            "flags": ""
          },
          {
            "source": 'LIC_FILES_CHKSUM[^=]*=\\s*"[^"]+',
            "flags": ""
          },
          {
            "source": 'SRC[^=]*=\\s*"[a-zA-Z0-9]+',
            "flags": ""
          }
        ],
        "paths": [
          {
            "source": "\\.bb$",
            "flags": ""
          },
          {
            "source": "\\.bbappend$",
            "flags": ""
          },
          {
            "source": "\\.bbclass$",
            "flags": ""
          },
          {
            "source": "\\.inc$",
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "github-app-token",
    "regex": {
      "source": "(?:ghu|ghs)_[0-9a-zA-Z]{36}",
      "flags": ""
    },
    "keywords": [
      "ghu_",
      "ghs_"
    ],
    "entropy": 3,
    "allowlists": [
      {
        "paths": [
          {
            "source": "(?:^|/)@octokit/auth-token/README\\.md$",
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "github-fine-grained-pat",
    "regex": {
      "source": "github_pat_\\w{82}",
      "flags": ""
    },
    "keywords": [
      "github_pat_"
    ],
    "entropy": 3
  },
  {
    "id": "github-oauth",
    "regex": {
      "source": "gho_[0-9a-zA-Z]{36}",
      "flags": ""
    },
    "keywords": [
      "gho_"
    ],
    "entropy": 3
  },
  {
    "id": "github-pat",
    "regex": {
      "source": "ghp_[0-9a-zA-Z]{36}",
      "flags": ""
    },
    "keywords": [
      "ghp_"
    ],
    "entropy": 3,
    "allowlists": [
      {
        "paths": [
          {
            "source": "(?:^|/)@octokit/auth-token/README\\.md$",
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "github-refresh-token",
    "regex": {
      "source": "ghr_[0-9a-zA-Z]{36}",
      "flags": ""
    },
    "keywords": [
      "ghr_"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-cicd-job-token",
    "regex": {
      "source": "glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}",
      "flags": ""
    },
    "keywords": [
      "glcbt-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-deploy-token",
    "regex": {
      "source": "gldt-[0-9a-zA-Z_\\-]{20}",
      "flags": ""
    },
    "keywords": [
      "gldt-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-feature-flag-client-token",
    "regex": {
      "source": "glffct-[0-9a-zA-Z_\\-]{20}",
      "flags": ""
    },
    "keywords": [
      "glffct-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-feed-token",
    "regex": {
      "source": "glft-[0-9a-zA-Z_\\-]{20}",
      "flags": ""
    },
    "keywords": [
      "glft-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-incoming-mail-token",
    "regex": {
      "source": "glimt-[0-9a-zA-Z_\\-]{25}",
      "flags": ""
    },
    "keywords": [
      "glimt-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-kubernetes-agent-token",
    "regex": {
      "source": "glagent-[0-9a-zA-Z_\\-]{50}",
      "flags": ""
    },
    "keywords": [
      "glagent-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-oauth-app-secret",
    "regex": {
      "source": "gloas-[0-9a-zA-Z_\\-]{64}",
      "flags": ""
    },
    "keywords": [
      "gloas-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-pat",
    "regex": {
      "source": "glpat-[\\w-]{20}",
      "flags": ""
    },
    "keywords": [
      "glpat-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-pat-routable",
    "regex": {
      "source": "\\bglpat-[0-9a-zA-Z_-]{27,300}\\.[0-9a-z]{2}[0-9a-z]{7}\\b",
      "flags": ""
    },
    "keywords": [
      "glpat-"
    ],
    "entropy": 4
  },
  {
    "id": "gitlab-ptt",
    "regex": {
      "source": "glptt-[0-9a-f]{40}",
      "flags": ""
    },
    "keywords": [
      "glptt-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-rrt",
    "regex": {
      "source": "GR1348941[\\w-]{20}",
      "flags": ""
    },
    "keywords": [
      "gr1348941"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-runner-authentication-token",
    "regex": {
      "source": "glrt-[0-9a-zA-Z_\\-]{20}",
      "flags": ""
    },
    "keywords": [
      "glrt-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-runner-authentication-token-routable",
    "regex": {
      "source": "\\bglrt-t\\d_[0-9a-zA-Z_\\-]{27,300}\\.[0-9a-z]{2}[0-9a-z]{7}\\b",
      "flags": ""
    },
    "keywords": [
      "glrt-"
    ],
    "entropy": 4
  },
  {
    "id": "gitlab-scim-token",
    "regex": {
      "source": "glsoat-[0-9a-zA-Z_\\-]{20}",
      "flags": ""
    },
    "keywords": [
      "glsoat-"
    ],
    "entropy": 3
  },
  {
    "id": "gitlab-session-cookie",
    "regex": {
      "source": "_gitlab_session=[0-9a-z]{32}",
      "flags": ""
    },
    "keywords": [
      "_gitlab_session="
    ],
    "entropy": 3
  },
  {
    "id": "gitter-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:gitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "gitter"
    ]
  },
  {
    "id": "gocardless-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:gocardless)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(live_[a-z0-9\\-_=]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "live_",
      "gocardless"
    ]
  },
  {
    "id": "grafana-api-key",
    "regex": {
      "source": `\\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "eyjrijoi"
    ],
    "entropy": 3
  },
  {
    "id": "grafana-cloud-api-token",
    "regex": {
      "source": `\\b(glc_[A-Za-z0-9+/]{32,400}={0,3})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "glc_"
    ],
    "entropy": 3
  },
  {
    "id": "grafana-service-account-token",
    "regex": {
      "source": `\\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "glsa_"
    ],
    "entropy": 3
  },
  {
    "id": "harness-api-key",
    "regex": {
      "source": "(?:pat|sat)\\.[a-zA-Z0-9_-]{22}\\.[a-zA-Z0-9]{24}\\.[a-zA-Z0-9]{20}",
      "flags": ""
    },
    "keywords": [
      "pat.",
      "sat."
    ]
  },
  {
    "id": "hashicorp-tf-api-token",
    "regex": {
      "source": "[a-z0-9]{14}\\.(?:atlasv1)\\.[a-z0-9\\-_=]{60,70}",
      "flags": "i"
    },
    "keywords": [
      "atlasv1"
    ],
    "entropy": 3.5
  },
  {
    "id": "hashicorp-tf-password",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:administrator_login_password|password)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}("[a-z0-9=_\\-]{8,20}")(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "administrator_login_password",
      "password"
    ],
    "entropy": 2,
    "scopePath": {
      "source": "\\.(?:tf|hcl)$",
      "flags": "i"
    }
  },
  {
    "id": "heroku-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:heroku)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "heroku"
    ]
  },
  {
    "id": "heroku-api-key-v2",
    "regex": {
      "source": `\\b((HRKU-AA[0-9a-zA-Z_-]{58}))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "hrku-aa"
    ],
    "entropy": 4
  },
  {
    "id": "hubspot-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:hubspot)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "hubspot"
    ]
  },
  {
    "id": "huggingface-access-token",
    "regex": {
      "source": `\\b(hf_(?:[a-z]{34}))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "hf_"
    ],
    "entropy": 2
  },
  {
    "id": "huggingface-organization-api-token",
    "regex": {
      "source": `\\b(api_org_(?:[a-z]{34}))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "api_org_"
    ],
    "entropy": 2
  },
  {
    "id": "infracost-api-token",
    "regex": {
      "source": `\\b(ico-[a-zA-Z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "ico-"
    ],
    "entropy": 3
  },
  {
    "id": "intercom-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:intercom)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{60})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "intercom"
    ]
  },
  {
    "id": "intra42-client-secret",
    "regex": {
      "source": `\\b(s-s4t2(?:ud|af)-[abcdef0123456789]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "intra",
      "s-s4t2ud-",
      "s-s4t2af-"
    ],
    "entropy": 3
  },
  {
    "id": "jfrog-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{73})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "jfrog",
      "artifactory",
      "bintray",
      "xray"
    ]
  },
  {
    "id": "jfrog-identity-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "jfrog",
      "artifactory",
      "bintray",
      "xray"
    ]
  },
  {
    "id": "jwt",
    "regex": {
      "source": `\\b(ey[a-zA-Z0-9]{17,}\\.ey[a-zA-Z0-9\\/\\\\_-]{17,}\\.(?:[a-zA-Z0-9\\/\\\\_-]{10,}={0,2})?)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "ey"
    ],
    "entropy": 3
  },
  {
    "id": "jwt-base64",
    "regex": {
      "source": "\\bZXlK(?:(?<alg>aGJHY2lPaU)|(?<apu>aGNIVWlPaU)|(?<apv>aGNIWWlPaU)|(?<aud>aGRXUWlPaU)|(?<b64>aU5qUWlP)|(?<crit>amNtbDBJanBi)|(?<cty>amRIa2lPaU)|(?<epk>bGNHc2lPbn)|(?<enc>bGJtTWlPaU)|(?<jku>cWEzVWlPaU)|(?<jwk>cWQyc2lPb)|(?<iss>cGMzTWlPaU)|(?<iv>cGRpSTZJ)|(?<kid>cmFXUWlP)|(?<key_ops>clpYbGZiM0J6SWpwY)|(?<kty>cmRIa2lPaUp)|(?<nonce>dWIyNWpaU0k2)|(?<p2c>d01tTWlP)|(?<p2s>d01uTWlPaU)|(?<ppt>d2NIUWlPaU)|(?<sub>emRXSWlPaU)|(?<svt>emRuUWlP)|(?<tag>MFlXY2lPaU)|(?<typ>MGVYQWlPaUp)|(?<url>MWNtd2l)|(?<use>MWMyVWlPaUp)|(?<ver>MlpYSWlPaU)|(?<version>MlpYSnphVzl1SWpv)|(?<x>NElqb2)|(?<x5c>NE5XTWlP)|(?<x5t>NE5YUWlPaU)|(?<x5ts256>NE5YUWpVekkxTmlJNkl)|(?<x5u>NE5YVWlPaU)|(?<zip>NmFYQWlPaU))[a-zA-Z0-9\\/\\\\_+\\-\\r\\n]{40,}={0,2}",
      "flags": ""
    },
    "keywords": [
      "zxlk"
    ],
    "entropy": 2
  },
  {
    "id": "kraken-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:kraken)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9\\/=_\\+\\-]{80,90})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "kraken"
    ]
  },
  {
    "id": "kubernetes-secret-yaml",
    "regex": {
      "source": `(?:\\bkind:[ \\t]*["']?\\bsecret\\b["']?(?:[\\s\\S]){0,200}?\\bdata:(?:[\\s\\S]){0,100}?\\s+([\\w.-]+:(?:[ \\t]*(?:\\||>[-+]?)\\s+)?[ \\t]*(?:["']?[a-z0-9+/]{10,}={0,3}["']?|\\{\\{[ \\t\\w"|$:=,.-]+}}|""|''))|\\bdata:(?:[\\s\\S]){0,100}?\\s+([\\w.-]+:(?:[ \\t]*(?:\\||>[-+]?)\\s+)?[ \\t]*(?:["']?[a-z0-9+/]{10,}={0,3}["']?|\\{\\{[ \\t\\w"|$:=,.-]+}}|""|''))(?:[\\s\\S]){0,200}?\\bkind:[ \\t]*["']?\\bsecret\\b["']?)`,
      "flags": "i"
    },
    "keywords": [
      "secret"
    ],
    "scopePath": {
      "source": "\\.ya?ml$",
      "flags": "i"
    },
    "allowlists": [
      {
        "regexes": [
          {
            "source": `[\\w.-]+:(?:[ \\t]*(?:\\||>[-+]?)\\s+)?[ \\t]*(?:\\{\\{[ \\t\\w"|$:=,.-]+}}|""|'')`,
            "flags": ""
          }
        ]
      },
      {
        "regexTarget": "match",
        "regexes": [
          {
            "source": "(kind:(?:[\\s\\S])+\\n---\\n(?:[\\s\\S])+\\bdata:|data:(?:[\\s\\S])+\\n---\\n(?:[\\s\\S])+\\bkind:)",
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "kucoin-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:kucoin)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{24})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "kucoin"
    ]
  },
  {
    "id": "kucoin-secret-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:kucoin)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "kucoin"
    ]
  },
  {
    "id": "launchdarkly-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:launchdarkly)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "launchdarkly"
    ]
  },
  {
    "id": "linear-api-key",
    "regex": {
      "source": "lin_api_[a-z0-9]{40}",
      "flags": "i"
    },
    "keywords": [
      "lin_api_"
    ],
    "entropy": 2
  },
  {
    "id": "linear-client-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:linear)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "linear"
    ],
    "entropy": 2
  },
  {
    "id": "linkedin-client-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:linked[_-]?in)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{14})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "linkedin",
      "linked_in",
      "linked-in"
    ],
    "entropy": 2
  },
  {
    "id": "linkedin-client-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:linked[_-]?in)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "linkedin",
      "linked_in",
      "linked-in"
    ],
    "entropy": 2
  },
  {
    "id": "lob-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:lob)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}((live|test)_[a-f0-9]{35})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "test_",
      "live_"
    ]
  },
  {
    "id": "lob-pub-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:lob)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}((test|live)_pub_[a-f0-9]{31})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "test_pub",
      "live_pub",
      "_pub"
    ]
  },
  {
    "id": "looker-client-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:looker)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "looker"
    ]
  },
  {
    "id": "looker-client-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:looker)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{24})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "looker"
    ]
  },
  {
    "id": "mailchimp-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:MailchimpSDK.initialize|mailchimp)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{32}-us\\d\\d)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "mailchimp"
    ]
  },
  {
    "id": "mailgun-private-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(key-[a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "mailgun"
    ]
  },
  {
    "id": "mailgun-pub-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(pubkey-[a-f0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "mailgun"
    ]
  },
  {
    "id": "mailgun-signing-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "mailgun"
    ]
  },
  {
    "id": "mapbox-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:mapbox)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(pk\\.[a-z0-9]{60}\\.[a-z0-9]{22})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "mapbox"
    ]
  },
  {
    "id": "mattermost-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:mattermost)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{26})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "mattermost"
    ]
  },
  {
    "id": "maxmind-license-key",
    "regex": {
      "source": `\\b([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "_mmk"
    ],
    "entropy": 4
  },
  {
    "id": "messagebird-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:message[_-]?bird)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{25})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "messagebird",
      "message-bird",
      "message_bird"
    ]
  },
  {
    "id": "messagebird-client-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:message[_-]?bird)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "messagebird",
      "message-bird",
      "message_bird"
    ]
  },
  {
    "id": "microsoft-teams-webhook",
    "regex": {
      "source": "https://[a-z0-9]+\\.webhook\\.office\\.com/webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}",
      "flags": ""
    },
    "keywords": [
      "webhook.office.com",
      "webhookb2",
      "incomingwebhook"
    ]
  },
  {
    "id": "netlify-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:netlify)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{40,46})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "netlify"
    ]
  },
  {
    "id": "new-relic-browser-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(NRJS-[a-f0-9]{19})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "nrjs-"
    ]
  },
  {
    "id": "new-relic-insert-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(NRII-[a-z0-9-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "nrii-"
    ]
  },
  {
    "id": "new-relic-user-api-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "new-relic",
      "newrelic",
      "new_relic"
    ]
  },
  {
    "id": "new-relic-user-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(NRAK-[a-z0-9]{27})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "nrak"
    ]
  },
  {
    "id": "notion-api-token",
    "regex": {
      "source": `\\b(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "ntn_"
    ],
    "entropy": 4
  },
  {
    "id": "npm-access-token",
    "regex": {
      "source": `\\b(npm_[a-z0-9]{36})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "npm_"
    ],
    "entropy": 2
  },
  {
    "id": "nuget-config-password",
    "regex": {
      "source": '<add key=\\"(?:(?:ClearText)?Password)\\"\\s*value=\\"(.{8,})\\"\\s*/>',
      "flags": "i"
    },
    "keywords": [
      "<add key="
    ],
    "entropy": 1,
    "scopePath": {
      "source": "nuget\\.config$",
      "flags": "i"
    },
    "allowlists": [
      {
        "regexes": [
          {
            "source": "33f!!lloppa",
            "flags": ""
          },
          {
            "source": "hal\\+9ooo_da!sY",
            "flags": ""
          },
          {
            "source": "^\\%\\S.*\\%$",
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "nytimes-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:nytimes|new-york-times,|newyorktimes)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9=_\\-]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "nytimes",
      "new-york-times",
      "newyorktimes"
    ]
  },
  {
    "id": "octopus-deploy-api-key",
    "regex": {
      "source": `\\b(API-[A-Z0-9]{26})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "api-"
    ],
    "entropy": 3
  },
  {
    "id": "okta-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:(?:[Oo]kta|OKTA))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(00[\\w=\\-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "okta"
    ],
    "entropy": 4
  },
  {
    "id": "openai-api-key",
    "regex": {
      "source": `\\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "t3blbkfj"
    ],
    "entropy": 3
  },
  {
    "id": "openshift-user-token",
    "regex": {
      "source": "\\b(sha256~[\\w-]{43})(?:[^\\w-]|$)",
      "flags": ""
    },
    "keywords": [
      "sha256~"
    ],
    "entropy": 3.5
  },
  {
    "id": "perplexity-api-key",
    "regex": {
      "source": `\\b(pplx-[a-zA-Z0-9]{48})(?:[\\x60'"\\s;]|\\\\[nr]|$|\\b)`,
      "flags": ""
    },
    "keywords": [
      "pplx-"
    ],
    "entropy": 4
  },
  {
    "id": "plaid-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:plaid)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(access-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "plaid"
    ]
  },
  {
    "id": "plaid-client-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:plaid)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{24})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "plaid"
    ],
    "entropy": 3.5
  },
  {
    "id": "plaid-secret-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:plaid)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{30})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "plaid"
    ],
    "entropy": 3.5
  },
  {
    "id": "planetscale-api-token",
    "regex": {
      "source": `\\b(pscale_tkn_[\\w=\\.-]{32,64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "pscale_tkn_"
    ],
    "entropy": 3
  },
  {
    "id": "planetscale-oauth-token",
    "regex": {
      "source": `\\b(pscale_oauth_[\\w=\\.-]{32,64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "pscale_oauth_"
    ],
    "entropy": 3
  },
  {
    "id": "planetscale-password",
    "regex": {
      "source": `\\b(pscale_pw_[\\w=\\.-]{32,64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "pscale_pw_"
    ],
    "entropy": 3
  },
  {
    "id": "postman-api-token",
    "regex": {
      "source": `\\b(PMAK-[a-f0-9]{24}\\-[a-f0-9]{34})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "pmak-"
    ],
    "entropy": 3
  },
  {
    "id": "prefect-api-token",
    "regex": {
      "source": `\\b(pnu_[a-zA-Z0-9]{36})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "pnu_"
    ],
    "entropy": 2
  },
  {
    "id": "private-key",
    "regex": {
      "source": "-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\\s\\S-]{64,}?KEY(?: BLOCK)?-----",
      "flags": "i"
    },
    "keywords": [
      "-----begin"
    ]
  },
  {
    "id": "privateai-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:private[_-]?ai)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "privateai",
      "private_ai",
      "private-ai"
    ],
    "entropy": 3
  },
  {
    "id": "pulumi-api-token",
    "regex": {
      "source": `\\b(pul-[a-f0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "pul-"
    ],
    "entropy": 2
  },
  {
    "id": "pypi-upload-token",
    "regex": {
      "source": "pypi-AgEIcHlwaS5vcmc[\\w-]{50,1000}",
      "flags": ""
    },
    "keywords": [
      "pypi-ageichlwas5vcmc"
    ],
    "entropy": 3
  },
  {
    "id": "rapidapi-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:rapidapi)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9_-]{50})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "rapidapi"
    ]
  },
  {
    "id": "readme-api-token",
    "regex": {
      "source": `\\b(rdme_[a-z0-9]{70})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "rdme_"
    ],
    "entropy": 2
  },
  {
    "id": "rubygems-api-token",
    "regex": {
      "source": `\\b(rubygems_[a-f0-9]{48})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "rubygems_"
    ],
    "entropy": 2
  },
  {
    "id": "scalingo-api-token",
    "regex": {
      "source": `\\b(tk-us-[\\w-]{48})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "tk-us-"
    ],
    "entropy": 2
  },
  {
    "id": "sendbird-access-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:sendbird)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sendbird"
    ]
  },
  {
    "id": "sendbird-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:sendbird)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sendbird"
    ]
  },
  {
    "id": "sendgrid-api-token",
    "regex": {
      "source": `\\b(SG\\.[a-z0-9=_\\-\\.]{66})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sg."
    ],
    "entropy": 2
  },
  {
    "id": "sendinblue-api-token",
    "regex": {
      "source": `\\b(xkeysib-[a-f0-9]{64}\\-[a-z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "xkeysib-"
    ],
    "entropy": 2
  },
  {
    "id": "sentry-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:sentry)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sentry"
    ],
    "entropy": 3
  },
  {
    "id": "sentry-org-token",
    "regex": {
      "source": "\\bsntrys_eyJpYXQiO[a-zA-Z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)[a-zA-Z0-9+/]{10,200}={0,2}_[a-zA-Z0-9+/]{43}(?:[^a-zA-Z0-9+/]|$)",
      "flags": ""
    },
    "keywords": [
      "sntrys_eyjpyxqio"
    ],
    "entropy": 4.5
  },
  {
    "id": "sentry-user-token",
    "regex": {
      "source": `\\b(sntryu_[a-f0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "sntryu_"
    ],
    "entropy": 3.5
  },
  {
    "id": "settlemint-application-access-token",
    "regex": {
      "source": `\\b(sm_aat_[a-zA-Z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "sm_aat"
    ],
    "entropy": 3
  },
  {
    "id": "settlemint-personal-access-token",
    "regex": {
      "source": `\\b(sm_pat_[a-zA-Z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "sm_pat"
    ],
    "entropy": 3
  },
  {
    "id": "settlemint-service-access-token",
    "regex": {
      "source": `\\b(sm_sat_[a-zA-Z0-9]{16})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "sm_sat"
    ],
    "entropy": 3
  },
  {
    "id": "shippo-api-token",
    "regex": {
      "source": `\\b(shippo_(?:live|test)_[a-fA-F0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "shippo_"
    ],
    "entropy": 2
  },
  {
    "id": "shopify-access-token",
    "regex": {
      "source": "shpat_[a-fA-F0-9]{32}",
      "flags": ""
    },
    "keywords": [
      "shpat_"
    ],
    "entropy": 2
  },
  {
    "id": "shopify-custom-access-token",
    "regex": {
      "source": "shpca_[a-fA-F0-9]{32}",
      "flags": ""
    },
    "keywords": [
      "shpca_"
    ],
    "entropy": 2
  },
  {
    "id": "shopify-private-app-access-token",
    "regex": {
      "source": "shppa_[a-fA-F0-9]{32}",
      "flags": ""
    },
    "keywords": [
      "shppa_"
    ],
    "entropy": 2
  },
  {
    "id": "shopify-shared-secret",
    "regex": {
      "source": "shpss_[a-fA-F0-9]{32}",
      "flags": ""
    },
    "keywords": [
      "shpss_"
    ],
    "entropy": 2
  },
  {
    "id": "sidekiq-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:BUNDLE_ENTERPRISE__CONTRIBSYS__COM|BUNDLE_GEMS__CONTRIBSYS__COM)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-f0-9]{8}:[a-f0-9]{8})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "bundle_enterprise__contribsys__com",
      "bundle_gems__contribsys__com"
    ]
  },
  {
    "id": "sidekiq-sensitive-url",
    "regex": {
      "source": "\\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems.contribsys.com|enterprise.contribsys.com)(?:[\\/|\\#|\\?|:]|$)",
      "flags": "i"
    },
    "keywords": [
      "gems.contribsys.com",
      "enterprise.contribsys.com"
    ]
  },
  {
    "id": "slack-app-token",
    "regex": {
      "source": "xapp-\\d-[A-Z0-9]+-\\d+-[a-z0-9]+",
      "flags": "i"
    },
    "keywords": [
      "xapp"
    ],
    "entropy": 2
  },
  {
    "id": "slack-bot-token",
    "regex": {
      "source": "xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
      "flags": ""
    },
    "keywords": [
      "xoxb"
    ],
    "entropy": 3
  },
  {
    "id": "slack-config-access-token",
    "regex": {
      "source": "xoxe.xox[bp]-\\d-[A-Z0-9]{163,166}",
      "flags": "i"
    },
    "keywords": [
      "xoxe.xoxb-",
      "xoxe.xoxp-"
    ],
    "entropy": 2
  },
  {
    "id": "slack-config-refresh-token",
    "regex": {
      "source": "xoxe-\\d-[A-Z0-9]{146}",
      "flags": "i"
    },
    "keywords": [
      "xoxe-"
    ],
    "entropy": 2
  },
  {
    "id": "slack-legacy-bot-token",
    "regex": {
      "source": "xoxb-[0-9]{8,14}-[a-zA-Z0-9]{18,26}",
      "flags": ""
    },
    "keywords": [
      "xoxb"
    ],
    "entropy": 2
  },
  {
    "id": "slack-legacy-token",
    "regex": {
      "source": "xox[os]-\\d+-\\d+-\\d+-[a-fA-F\\d]+",
      "flags": ""
    },
    "keywords": [
      "xoxo",
      "xoxs"
    ],
    "entropy": 2
  },
  {
    "id": "slack-legacy-workspace-token",
    "regex": {
      "source": "xox[ar]-(?:\\d-)?[0-9a-zA-Z]{8,48}",
      "flags": ""
    },
    "keywords": [
      "xoxa",
      "xoxr"
    ],
    "entropy": 2
  },
  {
    "id": "slack-user-token",
    "regex": {
      "source": "xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}",
      "flags": ""
    },
    "keywords": [
      "xoxp-",
      "xoxe-"
    ],
    "entropy": 2
  },
  {
    "id": "slack-webhook-url",
    "regex": {
      "source": "(?:https?://)?hooks.slack.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}",
      "flags": ""
    },
    "keywords": [
      "hooks.slack.com"
    ]
  },
  {
    "id": "snyk-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:snyk[_.-]?(?:(?:api|oauth)[_.-]?)?(?:key|token))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "snyk"
    ]
  },
  {
    "id": "sonar-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:sonar[_.-]?(login|token))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}((?:squ_|sqp_|sqa_)?[a-z0-9=_\\-]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sonar"
    ],
    "secretGroup": 2
  },
  {
    "id": "sourcegraph-access-token",
    "regex": {
      "source": `\\b(\\b(sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}|sgp_[a-fA-F0-9]{40}|[a-fA-F0-9]{40})\\b)(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sgp_",
      "sourcegraph"
    ],
    "entropy": 3
  },
  {
    "id": "square-access-token",
    "regex": {
      "source": `\\b((?:EAAA|sq0atp-)[\\w-]{22,60})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "sq0atp-",
      "eaaa"
    ],
    "entropy": 2
  },
  {
    "id": "squarespace-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:squarespace)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "squarespace"
    ]
  },
  {
    "id": "stripe-access-token",
    "regex": {
      "source": `\\b((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "sk_test",
      "sk_live",
      "sk_prod",
      "rk_test",
      "rk_live",
      "rk_prod"
    ],
    "entropy": 2
  },
  {
    "id": "sumologic-access-id",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:[\\w.-]{0,50}?(?:(?:[Ss]umo|SUMO))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3})(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(su[a-zA-Z0-9]{12})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sumo"
    ],
    "entropy": 3
  },
  {
    "id": "sumologic-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:(?:[Ss]umo|SUMO))(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{64})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "sumo"
    ],
    "entropy": 3
  },
  {
    "id": "telegram-bot-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:telegr)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9]{5,16}:(?:A)[a-z0-9_\\-]{34})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "telegr"
    ]
  },
  {
    "id": "travisci-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:travis)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{22})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "travis"
    ]
  },
  {
    "id": "twilio-api-key",
    "regex": {
      "source": "SK[0-9a-fA-F]{32}",
      "flags": ""
    },
    "keywords": [
      "sk"
    ],
    "entropy": 3
  },
  {
    "id": "twitch-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:twitch)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{30})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "twitch"
    ]
  },
  {
    "id": "twitter-access-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{45})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "twitter"
    ]
  },
  {
    "id": "twitter-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([0-9]{15,25}-[a-zA-Z0-9]{20,40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "twitter"
    ]
  },
  {
    "id": "twitter-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{25})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "twitter"
    ]
  },
  {
    "id": "twitter-api-secret",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{50})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "twitter"
    ]
  },
  {
    "id": "twitter-bearer-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(A{22}[a-zA-Z0-9%]{80,100})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "twitter"
    ]
  },
  {
    "id": "typeform-api-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:typeform)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(tfp_[a-z0-9\\-_\\.=]{59})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "tfp_"
    ]
  },
  {
    "id": "vault-batch-token",
    "regex": {
      "source": `\\b(hvb\\.[\\w-]{138,300})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": ""
    },
    "keywords": [
      "hvb."
    ],
    "entropy": 4
  },
  {
    "id": "vault-service-token",
    "regex": {
      "source": `\\b((?:hvs\\.[\\w-]{90,120}|s\\.(?:[a-z0-9]{24})))(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "hvs.",
      "s."
    ],
    "entropy": 3.5,
    "allowlists": [
      {
        "regexes": [
          {
            "source": "s\\.[A-Za-z]{24}",
            "flags": ""
          }
        ]
      }
    ]
  },
  {
    "id": "yandex-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(t1\\.[A-Z0-9a-z_-]+[=]{0,2}\\.[A-Z0-9a-z_-]{86}[=]{0,2})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "yandex"
    ]
  },
  {
    "id": "yandex-api-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(AQVN[A-Za-z0-9_\\-]{35,38})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "yandex"
    ]
  },
  {
    "id": "yandex-aws-access-token",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}(YC[a-zA-Z0-9_\\-]{38})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "yandex"
    ]
  },
  {
    "id": "zendesk-secret-key",
    "regex": {
      "source": `[\\w.-]{0,50}?(?:zendesk)(?:[ \\t\\w.-]{0,20})[\\s'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'"\\s=]{0,5}([a-z0-9]{40})(?:[\\x60'"\\s;]|\\\\[nr]|$)`,
      "flags": "i"
    },
    "keywords": [
      "zendesk"
    ]
  }
];
var PATH_RULES = [
  {
    "id": "pkcs12-file",
    "path": {
      "source": "(?:^|\\/)[^\\/]+\\.p(?:12|fx)$",
      "flags": "i"
    }
  }
];
var GLOBAL_ALLOWLIST = {
  "paths": [
    "gitleaks\\.toml",
    "\\.(?:bmp|gif|jpe?g|png|svg|tiff?)$",
    "\\.(?:eot|[ot]tf|woff2?)$",
    "\\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$",
    "go\\.(?:mod|sum|work(?:\\.sum)?)$",
    "(?:^|/)vendor/modules\\.txt$",
    "(?:^|/)vendor/(?:github\\.com|golang\\.org/x|google\\.golang\\.org|gopkg\\.in|istio\\.io|k8s\\.io|sigs\\.k8s\\.io)(?:/.*)?$",
    "(?:^|/)gradlew(?:\\.bat)?$",
    "(?:^|/)gradle\\.lockfile$",
    "(?:^|/)mvnw(?:\\.cmd)?$",
    "(?:^|/)\\.mvn/wrapper/MavenWrapperDownloader\\.java$",
    "(?:^|/)node_modules(?:/.*)?$",
    "(?:^|/)(?:deno\\.lock|npm-shrinkwrap\\.json|package-lock\\.json|pnpm-lock\\.yaml|yarn\\.lock)$",
    "(?:^|/)bower_components(?:/.*)?$",
    "(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\\.min)?\\.js(?:\\.map)?$",
    "(?:^|/)javascript\\.json$",
    "(?:^|/)(?:Pipfile|poetry)\\.lock$",
    "(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$",
    "(?:^|/)(?:lib(?:64)?/python[23](?:\\.\\d{1,2})+|python/[23](?:\\.\\d{1,2})+/lib(?:64)?)(?:/.*)?$",
    "(?:^|/)[a-z0-9_.]+-[0-9.]+\\.dist-info(?:/.+)?$",
    "(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$",
    "\\.gem$",
    "verification-metadata\\.xml",
    "Database.refactorlog",
    "(?:^|/)\\.git$"
  ],
  "regexes": [
    {
      "source": "^true|false|null$",
      "flags": "i"
    },
    {
      "source": "^(?:a+|b+|c+|d+|e+|f+|g+|h+|i+|j+|k+|l+|m+|n+|o+|p+|q+|r+|s+|t+|u+|v+|w+|x+|y+|z+|\\*+|\\.+)$",
      "flags": "i"
    },
    {
      "source": "^\\$(?:\\d+|{\\d+})$",
      "flags": ""
    },
    {
      "source": "^\\$(?:[A-Z_]+|[a-z_]+)$",
      "flags": ""
    },
    {
      "source": "^\\${(?:[A-Z_]+|[a-z_]+)}$",
      "flags": ""
    },
    {
      "source": "^\\{\\{[ \\t]*[\\w ().|]+[ \\t]*}}$",
      "flags": ""
    },
    {
      "source": `^\\$\\{\\{[ \\t]*(?:(?:env|github|secrets|vars)(?:\\.[A-Za-z]\\w+)+[\\w "'&./=|]*)[ \\t]*}}$`,
      "flags": ""
    },
    {
      "source": "^%(?:[A-Z_]+|[a-z_]+)%$",
      "flags": ""
    },
    {
      "source": "^%[+\\-# 0]?[bcdeEfFgGoOpqstTUvxX]$",
      "flags": ""
    },
    {
      "source": "^\\{\\d{0,2}}$",
      "flags": ""
    },
    {
      "source": "^@(?:[A-Z_]+|[a-z_]+)@$",
      "flags": ""
    },
    {
      "source": "^/Users/[a-z0-9]+/[\\w .-/]+$",
      "flags": "i"
    },
    {
      "source": "^/(?:bin|etc|home|opt|tmp|usr|var)/[\\w ./-]+$",
      "flags": ""
    }
  ],
  "stopwords": [
    "014df517-39d1-4453-b7b3-9930c563627c",
    "abcdefghijklmnopqrstuvwxyz"
  ]
};

// src/engine/scanner.ts
var ScanBudgetError = class extends Error {
  constructor(ms) {
    super(`scan exceeded its ${ms}ms budget`);
    this.name = "ScanBudgetError";
  }
};
var PLACEHOLDER = /SECRETGATE_[0-9a-f]{12}(?![0-9a-f])/g;
var SEPARATORS_ONLY = /^[\s"'`.,;:=_\-()[\]{}<>|/\\]{0,3}$/;
var hasMaterial = (text) => !SEPARATORS_ONLY.test(text);
var blanked = (text) => text.includes("SECRETGATE_") ? text.replace(PLACEHOLDER, (p) => "_".repeat(p.length)) : text;
function alreadyRedacted(secret) {
  if (!secret.includes("SECRETGATE_")) return false;
  const rest = secret.replace(PLACEHOLDER, "");
  return rest.length < secret.length && !hasMaterial(rest);
}
function compileAllowlist(a) {
  return {
    condition: a.condition === "AND" ? "AND" : "OR",
    regexTarget: a.regexTarget ?? "secret",
    regexes: (a.regexes ?? []).map((r) => new RegExp(r.source, r.flags)),
    stopwords: a.stopwords ?? [],
    paths: (a.paths ?? []).map((r) => new RegExp(r.source, r.flags))
  };
}
var IIN = /^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d{2})\d{12})$/;
var PLACEHOLDER_WORDS = /* @__PURE__ */ new Set([
  "password",
  "passwd",
  "pass",
  "secret",
  "changeme",
  "change-me",
  "example",
  "examplepassword",
  "test",
  "testpassword",
  "token",
  "your_password",
  "yourpassword",
  "admin",
  "root",
  "user",
  "username",
  "guest",
  "none",
  "null",
  "redacted",
  "hunter2",
  "placeholder"
]);
function unquote(v) {
  const first = v[0];
  if ((first === '"' || first === "'" || first === "`") && v.length >= 2 && v[v.length - 1] === first) {
    return v.slice(1, -1);
  }
  return v;
}
function looksLikeInterpolation(v) {
  return /^\$\{[^{}]*\}$/.test(v) || // ${VAR}, ${this.key}, ${env:DB_PASSWORD}
  /^\$\([^()]*\)$/.test(v) || // $(cat /run/secrets/db)
  /^#\{.*\}$/.test(v) || // Ruby / CoffeeScript #{...}
  /^\{\{.*\}\}$/.test(v) || // Jinja / Go / Handlebars {{ ... }}
  /^\{[A-Za-z_][\w.]*\}$/.test(v) || // Python str.format {settings.api_key}
  /^%\([A-Za-z_]\w*\)[a-z]$/.test(v) || // printf mapping %(db_password)s
  /^<%=?[\s\S]*%>$/.test(v);
}
function looksLikePlaceholder(raw) {
  const v = unquote(raw);
  const low = v.toLowerCase();
  if (PLACEHOLDER_WORDS.has(low)) return true;
  if (/^[*x•.\-_]+$/.test(v)) return true;
  if (/^\$\{?[a-z_][\w]*\}?$/i.test(v)) return true;
  if (looksLikeInterpolation(v.trim())) return true;
  if (/^%[a-z_]+%$/i.test(v)) return true;
  if (/^<[^>]+>$/.test(v)) return true;
  if (/^[a-z]+$/.test(low) && new Set(low).size <= 3) return true;
  return false;
}
function looksLikeFilesystemPath(raw) {
  const v = unquote(raw);
  if (!/^(?:\/|\.\.?\/|~\/|[A-Za-z]:[\\/])/.test(v)) return false;
  const separators = (v.match(/[\\/]/g) ?? []).length;
  if (separators < 2) return false;
  return /^[A-Za-z0-9._\-\\/: ]+$/.test(v);
}
var NAME_TRUSTING_RULES = /* @__PURE__ */ new Set(["generic-api-key", "password-assignment"]);
function assignedName(text, lineStart, valueStart) {
  const before = text.slice(Math.max(lineStart, valueStart - 160), valueStart);
  const head = before.replace(/[\s"'`=:>,|?]+$/, "");
  const phrase = /[\w.\- \t]*$/.exec(head)[0];
  return phrase.split(/[ \t]+/).filter((w) => w !== "");
}
var alnum = (v) => v.toLowerCase().replace(/[^a-z0-9]/g, "");
var nameKeywords;
function nameTrustingKeywords() {
  nameKeywords ??= [...new Set(COMPILED.filter((r) => NAME_TRUSTING_RULES.has(r.id)).flatMap((r) => r.keywords))];
  return nameKeywords;
}
var namesACredential = (text) => {
  const low = text.toLowerCase();
  return nameTrustingKeywords().some((k) => low.includes(k));
};
var PUBLIC_NAME = /pub(?:lic)?[ _.-]?key(s?)(?![a-z])/i;
function namedPublic(name) {
  const label = name.slice(-3).join(" ");
  const m = PUBLIC_NAME.exec(label);
  return m !== null && !namesACredential(`${label.slice(0, m.index)} ${label.slice(m.index + m[0].length)}`);
}
function publishableByName(value, name) {
  if (!/^pk_(?:test|live)_[A-Za-z0-9]+$/.test(value)) return false;
  const label = name.slice(-3).join(" ");
  const says = /publi(?:c|shable)/i.exec(label);
  if (says === null) return false;
  const rest = `${label.slice(0, says.index)} ${label.slice(says.index + says[0].length)}`.replace(/key/i, "");
  return !namesACredential(rest);
}
function notASecretInContext(secret, name) {
  const value = unquote(secret);
  const last = name[name.length - 1];
  if (last !== void 0 && alnum(last).length >= 6 && alnum(last) === alnum(value)) return true;
  return publishableByName(value, name) || namedPublic(name);
}
var GITHUB_TOKEN_RULES = /* @__PURE__ */ new Set(["github-pat", "github-fine-grained-pat", "github-oauth", "github-app-token", "github-refresh-token"]);
var EIGHT_IN_A_ROW = /(.)\1{7}/;
var BUILTIN_RULES = [
  {
    id: "credit-card-number",
    // The lookarounds exclude a DECIMAL context, not just an adjacent digit. On
    // a 42k-file corpus, 231 of 250 card findings were SVG path/ellipse
    // coordinates and the rest geo fixtures: a long fraction satisfies Luhn
    // roughly one time in ten, and vector art emits thousands of them. A PAN is
    // never written immediately after a decimal point, nor immediately before
    // one followed by digits.
    re: /(?<![\d.-])(\d(?:[ -]?\d){12,18})(?![\d-])(?!\.\d)/dg,
    keywords: [],
    allowlists: [],
    post: (secret) => {
      const digits = secret.replace(/[ -]/g, "");
      return IIN.test(digits) && luhnValid(digits);
    }
  },
  // Credentials embedded in a URL / connection string: scheme://[user]:PASSWORD@host
  // (postgres, mysql, mongodb+srv, redis, amqp, https basic-auth, …). gitleaks
  // ships no generic rule for this and it is an extremely common leak. The
  // captured group is the PASSWORD; a placeholder-ish value is skipped.
  {
    id: "url-credentials",
    // The scheme is bounded and anchored on a non-scheme character: `\b` fired
    // after every `.`/`-`, making `x://a.a.a.…` quadratic (6 s on 160 KB), and
    // the scan deadline is only checked between rules.
    re: /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,31}:\/\/[^\s:/@]{0,256}:([^\s:/@]{3,256})@[^\s]+/dgi,
    keywords: ["://"],
    allowlists: [],
    post: (secret) => !looksLikePlaceholder(secret),
    // The username and the scheme are only knowable from the whole match, so
    // this gate can't live in `post`. 44 of 196 URL-credential findings on the
    // corpus repeated one or the other — the canonical docker-compose and
    // tutorial string, where the password IS `postgres`, `root` or `mongodb`.
    // EQUALITY, never containment: a password that merely BEGINS with the
    // username still fires. (Spelling that counter-example out as a real URL
    // here would trip the repo's own self-scan, which reads this comment.)
    postMatch: (secret, match) => {
      const m = /^([a-z][a-z0-9+.-]*):\/\/([^\s:/@]*):/i.exec(match);
      if (!m) return true;
      const low = secret.toLowerCase();
      const scheme = m[1].toLowerCase().split("+")[0];
      return low !== m[2].toLowerCase() && low !== scheme;
    }
  },
  // QUOTED password / secret assignment with a BROADER value charset than
  // gitleaks' generic-api-key (which stops at `[\w.=-]`, missing `$!@#…`).
  // Quoted-only on purpose: an unquoted value can't be told apart from ordinary
  // code (`secret === undefined`, `apiKey = getKey()`), which floods false
  // positives — quoted values after a secret keyword are almost always literals.
  // Entropy-gated and placeholder-filtered.
  {
    id: "password-assignment",
    re: /(?:password|passwd|pwd|secret|access[_-]?key|api[_-]?key|auth[_-]?token)["']?\s*(?:[:=]|:=|=>)\s*(?:"([^"\n]{6,200})"|'([^'\n]{6,200})'|`([^`\n]{6,200})`)/dgi,
    keywords: ["password", "passwd", "pwd", "secret", "key", "token"],
    entropy: 3,
    allowlists: [],
    // Whitespace disqualifies the value. gitleaks' generic-api-key stops at
    // `[\w.=-]`, so upstream never matches a spaced value at all; this rule
    // widened the charset to catch punctuation-heavy passwords, and that
    // widening is exactly what let prose in. 155 of 649 findings on the corpus
    // held a space, and every sampled one was a UI label or a sentence
    // (`"password": "Client Secret"` in Airflow's connection-form metadata).
    // The cost is a spaced passphrase, which this rule now leaves to a real
    // password manager — the same trade-off the README already states.
    post: (secret) => !/\s/.test(secret) && !looksLikePlaceholder(secret) && !looksLikeFilesystemPath(secret) && !alreadyRedacted(secret)
  },
  // Credentials a coding agent's .env commonly holds and gitleaks ships no rule
  // for (fed one by one to both engines, gitleaks 8.30 missed all four). The
  // vendor prefix carries the confidence, so no keyword context is required;
  // the length ranges absorb a format revision, the entropy gate a dummy.
  {
    id: "groq-api-key",
    re: /(?<![A-Za-z0-9_])(gsk_[A-Za-z0-9]{48,60})(?![A-Za-z0-9])/dg,
    keywords: ["gsk_"],
    entropy: 3,
    allowlists: []
  },
  {
    id: "replicate-api-token",
    re: /(?<![A-Za-z0-9_])(r8_[A-Za-z0-9]{35,40})(?![A-Za-z0-9])/dg,
    keywords: ["r8_"],
    entropy: 3,
    allowlists: []
  },
  {
    id: "xai-api-key",
    re: /(?<![A-Za-z0-9_-])(xai-[A-Za-z0-9]{70,100})(?![A-Za-z0-9])/dg,
    keywords: ["xai-"],
    entropy: 3,
    allowlists: []
  },
  // Anyone holding the URL can post as the webhook; the token is its last part.
  {
    id: "discord-webhook-url",
    re: /https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/(?:v\d{1,2}\/)?webhooks\/\d{17,20}\/([\w-]{60,80})(?![\w-])/dgi,
    keywords: ["discord"],
    entropy: 3,
    allowlists: []
  }
];
var COMPILED = [
  ...RULES.map((r) => ({
    id: r.id,
    re: new RegExp(r.regex.source, r.regex.flags.includes("g") ? r.regex.flags + "d" : r.regex.flags + "dg"),
    entropy: r.entropy,
    secretGroup: r.secretGroup,
    keywords: r.keywords,
    allowlists: (r.allowlists ?? []).map(compileAllowlist),
    scope: r.scopePath ? new RegExp(r.scopePath.source, r.scopePath.flags) : void 0
  })),
  ...BUILTIN_RULES
];
var RULE_SOURCE_BLOB;
function isRuleSourceText(secret) {
  RULE_SOURCE_BLOB ??= COMPILED.flatMap((r) => [r.re.source, JSON.stringify(r.re.source).slice(1, -1)]).join("\0");
  return !secret.includes("\0") && RULE_SOURCE_BLOB.includes(secret);
}
function isNonSecret(secret) {
  return alreadyRedacted(secret) || isRuleSourceText(secret) || looksLikePlaceholder(secret);
}
function isNonSecretInContext(text, start, secret, ruleId) {
  if (GITHUB_TOKEN_RULES.has(ruleId) && EIGHT_IN_A_ROW.test(secret)) return true;
  if (!NAME_TRUSTING_RULES.has(ruleId)) return false;
  return notASecretInContext(secret, assignedName(blanked(text), text.lastIndexOf("\n", start - 1) + 1, start));
}
var PATH_RULES_COMPILED = PATH_RULES.map((r) => ({ id: r.id, re: new RegExp(r.path.source, r.path.flags.replaceAll(/[gy]/g, "")) }));
function sensitiveFileNameRule(path) {
  return PATH_RULES_COMPILED.find((r) => r.re.test(path))?.id;
}
var GLOBAL_PATHS = GLOBAL_ALLOWLIST.paths.map((p) => new RegExp(p));
var GLOBAL_REGEXES = GLOBAL_ALLOWLIST.regexes.map((r) => new RegExp(r.source, r.flags));
var GLOBAL_STOPWORDS = GLOBAL_ALLOWLIST.stopwords;
function lineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") starts.push(i + 1);
  }
  return starts;
}
function lineAt(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = lo + hi + 1 >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}
function lineText(text, starts, line) {
  const start = starts[line];
  const end = line + 1 < starts.length ? starts[line + 1] - 1 : text.length;
  return text.slice(start, end);
}
function allowlistMatches(a, secret, target, sourcePath) {
  const checks = [];
  if (a.regexes.length > 0) checks.push(a.regexes.some((re) => re.test(target)));
  if (a.stopwords.length > 0) {
    const lowerSecret = secret.toLowerCase();
    checks.push(a.stopwords.some((s) => lowerSecret.includes(s)));
  }
  if (a.paths.length > 0) checks.push(sourcePath !== void 0 && a.paths.some((re) => re.test(sourcePath)));
  if (checks.length === 0) return false;
  return a.condition === "AND" ? checks.every(Boolean) : checks.some(Boolean);
}
function pickSecret(match, secretGroup) {
  const indices = match.indices;
  if (secretGroup && secretGroup > 0 && match[secretGroup] !== void 0) {
    const [s2, e2] = indices[secretGroup];
    return { secret: match[secretGroup], start: s2, end: e2 };
  }
  for (let g = 1; g < match.length; g++) {
    if (match[g] !== void 0 && match[g].length > 0) {
      const [s2, e2] = indices[g];
      return { secret: match[g], start: s2, end: e2 };
    }
  }
  const [s, e] = indices[0];
  return { secret: match[0], start: s, end: e };
}
function scanRaw(text, cfg, deadline, merge = true) {
  if (text.length === 0) return [];
  const subject = blanked(text);
  const lower = subject.toLowerCase();
  const starts = lineStarts(text);
  const pragmaLines = cfg.pragmas === false ? /* @__PURE__ */ new Set() : pragmaAllowedLines(text);
  const findings = [];
  for (const rule of COMPILED) {
    if (performance.now() > deadline) throw new ScanBudgetError(cfg.deadlineMs);
    if (isDisabledRule(rule.id, cfg.allowlist)) continue;
    if (rule.scope && cfg.sourcePath && !rule.scope.test(cfg.sourcePath)) continue;
    if (rule.keywords.length > 0 && !rule.keywords.some((k) => lower.includes(k))) continue;
    rule.re.lastIndex = 0;
    for (const match of subject.matchAll(rule.re)) {
      const { start, end } = pickSecret(match, rule.secretGroup);
      const secret = text.slice(start, end);
      const fullMatch = text.slice(match.index, match.index + match[0].length);
      const matchContext = subject === text ? fullMatch : subject.slice(match.index, start) + secret + subject.slice(end, match.index + match[0].length);
      if (secret.length === 0) continue;
      if (alreadyRedacted(secret)) continue;
      if (rule.post && !rule.post(secret)) continue;
      if (rule.postMatch && !rule.postMatch(secret, matchContext)) continue;
      if (isRuleSourceText(secret)) continue;
      if (looksLikePlaceholder(secret)) continue;
      if (GITHUB_TOKEN_RULES.has(rule.id) && EIGHT_IN_A_ROW.test(secret)) continue;
      const entropy = shannonEntropy(secret);
      if (rule.entropy !== void 0 && entropy <= rule.entropy) continue;
      const line = lineAt(starts, start);
      if (pragmaLines.has(line)) continue;
      if (NAME_TRUSTING_RULES.has(rule.id) && notASecretInContext(secret, assignedName(subject, starts[line], start))) continue;
      let allowed = false;
      for (const a of rule.allowlists) {
        const target = a.regexTarget === "match" ? matchContext : a.regexTarget === "line" ? lineText(subject, starts, line) : secret;
        if (allowlistMatches(a, secret, target, cfg.sourcePath)) {
          allowed = true;
          break;
        }
      }
      if (allowed) continue;
      if (GLOBAL_REGEXES.length > 0 && GLOBAL_REGEXES.some((re) => re.test(secret))) continue;
      if (GLOBAL_STOPWORDS.length > 0 && GLOBAL_STOPWORDS.some((s) => secret.toLowerCase().includes(s))) continue;
      if (isAllowedValue(secret, cfg.allowlist)) continue;
      findings.push({ ruleId: rule.id, match: fullMatch, secret, start, end, entropy, line });
    }
  }
  const kept = merge ? dedupe(findings, text) : findings;
  if (isDisabledRule(AWS_SECRET_RULE, cfg.allowlist)) return kept;
  return withAwsSecretKeys(kept, text, starts, pragmaLines, cfg);
}
var AWS_SECRET_RULE = "aws-secret-access-key";
var AWS_KEY_ID_RULE = "aws-access-token";
var AWS_SECRET_AFTER_ID = /["'`]?[ \t]{0,3}[:,][ \t]{0,3}["'`]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/y;
var AWS_SECRET_ENTROPY = 3.5;
function withAwsSecretKeys(findings, text, starts, pragmaLines, cfg) {
  const paired = [];
  for (const id of findings) {
    if (id.ruleId !== AWS_KEY_ID_RULE) continue;
    AWS_SECRET_AFTER_ID.lastIndex = id.end;
    const m = AWS_SECRET_AFTER_ID.exec(text);
    if (!m) continue;
    const secret = m[1];
    const start = m.index + m[0].length - secret.length;
    const end = start + secret.length;
    if (findings.some((f) => f.start < end && start < f.end)) continue;
    if (/^[0-9A-Fa-f]+$/.test(secret)) continue;
    const entropy = shannonEntropy(secret);
    if (entropy <= AWS_SECRET_ENTROPY) continue;
    const line = lineAt(starts, start);
    if (pragmaLines.has(line) || isAllowedValue(secret, cfg.allowlist)) continue;
    paired.push({ ruleId: AWS_SECRET_RULE, match: text.slice(id.start, end), secret, start, end, entropy, line });
  }
  return paired.length === 0 ? findings : [...findings, ...paired].sort((a, b) => a.start - b.start);
}
var specificity = (ruleId) => ruleId === "generic-api-key" ? 0 : ruleId === "password-assignment" ? 1 : 2;
function dedupe(findings, text) {
  const sorted = [...findings].sort((a, b) => a.start - b.start || b.end - a.end);
  const kept = [];
  for (const f of sorted) {
    const other = kept[kept.length - 1];
    if (other === void 0 || f.start >= other.end) {
      kept.push(f);
      continue;
    }
    const preferF = specificity(f.ruleId) > specificity(other.ruleId);
    if (f.end <= other.end) {
      const around = text.slice(other.start, f.start) + text.slice(f.end, other.end);
      if (preferF && !hasMaterial(around)) kept[kept.length - 1] = f;
      continue;
    }
    const named = preferF ? f : other;
    const secret = text.slice(other.start, f.end);
    const merged = { ...named, match: secret, secret, start: other.start, end: f.end, entropy: shannonEntropy(secret), line: other.line };
    delete merged.encoding;
    kept[kept.length - 1] = merged;
  }
  return kept;
}
var RUN_CLASS = new Uint8Array(128);
var SEXTET = new Int8Array(128).fill(-1);
var NIBBLE = new Int8Array(128).fill(-1);
{
  const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  for (let i = 0; i < 62; i++) {
    RUN_CLASS[b64.charCodeAt(i)] = 1;
    SEXTET[b64.charCodeAt(i)] = i;
  }
  for (const [c, cls, v] of [
    ["+", 2, 62],
    ["/", 2, 63],
    ["-", 3, 62],
    ["_", 3, 63]
  ]) {
    RUN_CLASS[c.charCodeAt(0)] = cls;
    SEXTET[c.charCodeAt(0)] = v;
  }
  for (let i = 0; i < 16; i++) {
    NIBBLE["0123456789abcdef".charCodeAt(i)] = i;
    NIBBLE["0123456789ABCDEF".charCodeAt(i)] = i;
  }
}
var UTF8 = new TextDecoder("utf-8", { fatal: true });
var isControl = (c) => c < 32 ? c !== 9 && c !== 10 && c !== 13 : c >= 127 && c <= 159;
function utf8Step(b, owed) {
  if (owed > 0) return b >= 128 && b <= 191 ? owed - 1 : -1;
  if (b < 128) return isControl(b) ? -1 : 0;
  return b >= 194 && b <= 223 ? 1 : b >= 224 && b <= 239 ? 2 : b >= 240 && b <= 244 ? 3 : -1;
}
function hexIsText(text, start, end) {
  let owed = 0;
  for (let i = start; i < end; i += 2) {
    owed = utf8Step(NIBBLE[text.charCodeAt(i)] << 4 | NIBBLE[text.charCodeAt(i + 1)], owed);
    if (owed < 0) return false;
  }
  return owed === 0;
}
function base64IsText(text, start, end) {
  let owed = 0;
  let acc = 0;
  let bits = 0;
  for (let i = start; i < end; i++) {
    acc = (acc << 6 | SEXTET[text.charCodeAt(i)]) & 16383;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      owed = utf8Step(acc >> bits & 255, owed);
      if (owed < 0) return false;
    }
  }
  return owed === 0;
}
var HAS_ESCAPE = 1;
var NOT_HEX = 2;
var BASE64_ONLY = 4;
var BASE64URL_ONLY = 8;
function decodeRun(text, start, end, pad, seen) {
  const length = end - start;
  let value;
  let encoding;
  if (seen & HAS_ESCAPE) {
    const raw = text.slice(start, end);
    try {
      value = decodeURIComponent(raw);
    } catch {
      return void 0;
    }
    if (value === raw) return void 0;
    encoding = "percent";
  } else {
    if (!(seen & NOT_HEX) && pad === 0 && length >= 16 && length % 2 === 0) {
      if (!hexIsText(text, start, end)) return void 0;
      encoding = "hex";
    } else {
      if (length < 12 || pad > 0 && length % 4 !== 0) return void 0;
      if (seen & BASE64_ONLY && seen & BASE64URL_ONLY) return void 0;
      const body = end - pad;
      const rem = (body - start) % 4;
      if (rem === 1 || rem > 1 && (SEXTET[text.charCodeAt(body - 1)] & (rem === 2 ? 15 : 3)) !== 0) return void 0;
      if (!base64IsText(text, start, body)) return void 0;
      encoding = seen & BASE64URL_ONLY ? "base64url" : "base64";
    }
    try {
      value = UTF8.decode(Buffer.from(text.slice(start, end - pad), encoding));
    } catch {
      return void 0;
    }
  }
  if (value.length < 8) return void 0;
  for (let i = 0; i < value.length; i++) if (isControl(value.charCodeAt(i))) return void 0;
  return { value, encoding };
}
function scan(text, cfg = {}) {
  if (text.length === 0) return [];
  if (cfg.sourcePath && (GLOBAL_PATHS.some((re) => re.test(cfg.sourcePath)) || isAllowedPath(cfg.sourcePath, cfg.allowlist))) return [];
  const deadline = cfg.deadlineMs !== void 0 ? performance.now() + cfg.deadlineMs : Number.POSITIVE_INFINITY;
  const plain = scanRaw(text, cfg, deadline);
  const runs = [];
  const pieces = [];
  let length = 0;
  const push = (piece) => {
    pieces.push(piece);
    length += piece.length;
  };
  const lineEndFrom = (from) => {
    const nl = text.indexOf("\n", from);
    return nl === -1 ? text.length : nl;
  };
  let line = 0;
  let lineStart = 0;
  let lineEnd = lineEndFrom(0);
  let open = false;
  let copied = 0;
  const marked = text.includes("SECRETGATE_");
  const isEscape = (i) => text.charCodeAt(i) === 37 && NIBBLE[text.charCodeAt(i + 1)] >= 0 && NIBBLE[text.charCodeAt(i + 2)] >= 0;
  let runsSeen = 0;
  for (let i = 0; i < text.length; ) {
    const start = i;
    let units = 0;
    let seen = 0;
    for (; ; ) {
      const c = text.charCodeAt(i);
      const cls = c < 128 ? RUN_CLASS[c] : 0;
      if (cls !== 0) {
        if (NIBBLE[c] < 0) seen |= NOT_HEX;
        if (cls === 2) seen |= BASE64_ONLY;
        else if (cls === 3) seen |= BASE64URL_ONLY;
        i++;
      } else if (c === 37 && isEscape(i)) {
        seen |= HAS_ESCAPE;
        i += 3;
      } else break;
      units++;
    }
    if (units === 0) {
      i++;
      continue;
    }
    let pad = 0;
    while (pad < 2 && text.charCodeAt(i) === 61) {
      pad++;
      i++;
    }
    if (units < 8) continue;
    if ((++runsSeen & 255) === 0 && performance.now() > deadline) throw new ScanBudgetError(cfg.deadlineMs);
    if (marked && alreadyRedacted(text.slice(start, i))) continue;
    const decoded = decodeRun(text, start, i, pad, seen);
    if (decoded === void 0 || isAllowedValue(text.slice(start, i), cfg.allowlist)) continue;
    const end = i;
    if (start > lineEnd) {
      if (open) push(text.slice(copied, lineEnd));
      open = false;
      do {
        lineStart = lineEnd + 1;
        lineEnd = lineEndFrom(lineStart);
        line++;
      } while (start > lineEnd);
    }
    if (!open) {
      if (length > 0) push("\n");
      open = true;
      copied = lineStart;
    }
    push(text.slice(copied, start));
    runs.push({ from: length, to: length + decoded.value.length, start, end, line, encoding: decoded.encoding });
    push(decoded.value);
    copied = end;
  }
  if (runs.length === 0) return plain;
  if (open) push(text.slice(copied, lineEnd));
  const decodedFindings = scanRaw(pieces.join(""), { ...cfg, pragmas: false }, deadline, false);
  const best = new Array(runs.length);
  for (const f of decodedFindings) {
    let lo = 0;
    let hi = runs.length - 1;
    while (lo < hi) {
      const mid = lo + hi + 1 >> 1;
      if (runs[mid].from <= f.start) lo = mid;
      else hi = mid - 1;
    }
    const r = runs[lo];
    if (f.start < r.from || f.end > r.to) continue;
    const prev = best[lo];
    const rank = prev === void 0 ? 1 : specificity(f.ruleId) - specificity(prev.ruleId) || f.end - f.start - (prev.end - prev.start);
    if (rank > 0) best[lo] = f;
  }
  let pragmaLines;
  const mapped = [];
  let p = 0;
  for (let i = 0; i < runs.length; i++) {
    const f = best[i];
    if (f === void 0) continue;
    const r = runs[i];
    if (cfg.pragmas !== false && (pragmaLines ??= pragmaAllowedLines(text)).has(r.line)) continue;
    while (p < plain.length && plain[p].end <= r.start) p++;
    if (p < plain.length && plain[p].start <= r.start && r.end <= plain[p].end) continue;
    const original = text.slice(r.start, r.end);
    mapped.push({ ruleId: f.ruleId, match: original, secret: original, start: r.start, end: r.end, entropy: f.entropy, line: r.line, encoding: r.encoding });
  }
  return mapped.length === 0 ? plain : dedupe([...plain, ...mapped], text);
}

// src/hooks/claude-code.ts
init_config2();

// src/prompt-directive.ts
var SKILL_DISABLE = /^[/$]secretgate\s+(?:disable|off|pause|stop)(\s+(?:--)?scope)?\s*[.!]?$/i;
var SKILL_ENABLE = /^[/$]secretgate\s+(?:enable|on|resume)\s*[.!]?$/i;
function promptDirective(prompt) {
  const first = prompt.split(/\r?\n/).find((l) => l.trim() !== "");
  if (first === void 0) return void 0;
  const line = first.trim().replace(/^(["'`])(.*)\1$/, "$2").trim();
  const off = SKILL_DISABLE.exec(line);
  if (off) return { action: "disable", liftScope: Boolean(off[1]) };
  if (SKILL_ENABLE.test(line)) return { action: "enable" };
  return void 0;
}
function applyPromptDirective(directive, sessionId, cwd) {
  if (!sessionId) {
    return "secretgate: this agent did not report a session id, so it cannot be paused from the conversation \u2014 run `secretgate disable --session` in a terminal instead.";
  }
  if (directive.action === "enable") {
    const cleared = removePause("session", sessionId);
    const still = disableState({ sessionId, cwd });
    if (still.disabled) {
      const how = still.scope === "env" ? "unset SECRETGATE_DISABLE and restart the agent" : "run `secretgate enable` in a terminal";
      return `secretgate: ${cleared.length > 0 ? "this session's pause is cleared, but " : ""}secretgate is still DISABLED here \u2014 ${describeDisable(still)}. That pause is not the session's own: ${how}.`;
    }
    return cleared.length > 0 ? "secretgate: re-enabled for this session, at your request. Prompts, tool input and tool output are scanned again." : "secretgate: already active for this session.";
  }
  addPause({ scope: "session", target: sessionId, minutes: null, cwd, lifetime: true, liftScope: directive.liftScope });
  return [
    "secretgate: DISABLED for this session only, at your request \u2014 prompts, tool input and tool output are no longer scanned until the session ends (24 h at most).",
    directive.liftScope ? "The project scope is lifted too." : "A project scope, if any, stays enforced (type `/secretgate off scope` to lift it too).",
    "Type `/secretgate on` to turn it back on. A new session is protected automatically."
  ].join(" ");
}

// src/redact.ts
init_placeholder();
var MAX_ROUNDS = 3;
var RedactionUnsettledError = class extends Error {
  constructor() {
    super(`redaction did not settle in ${MAX_ROUNDS} rounds`);
    this.name = "RedactionUnsettledError";
  }
};
function redactText(text, vault, source, cfg = {}, extra) {
  let deadline = cfg.deadlineMs !== void 0 ? performance.now() + cfg.deadlineMs : void 0;
  const scanNow = (t) => scan(t, { ...cfg, pragmas: cfg.pragmas ?? false, ...deadline !== void 0 ? { deadlineMs: deadline - performance.now() } : {} });
  const ruleFindings = scanNow(text);
  let findings = ruleFindings;
  if (extra) {
    const t0 = performance.now();
    let proposed = [];
    try {
      proposed = extra(text, ruleFindings);
    } catch {
    }
    const added = proposed.filter((x) => x.end > x.start && !ruleFindings.some((f) => f.start < x.end && x.start < f.end));
    if (deadline !== void 0) deadline += performance.now() - t0;
    const disjoint = [];
    for (const x of [...added].sort((a, b) => a.start - b.start)) if (disjoint.every((d) => x.start >= d.end || x.end <= d.start)) disjoint.push(x);
    if (disjoint.length > 0) findings = [...ruleFindings, ...disjoint].sort((a, b) => a.start - b.start);
  }
  if (findings.length === 0) return { text, findings, replaced: [] };
  const replaced = [];
  let current = text;
  let found = findings;
  for (let round = 0; found.length > 0 && round < MAX_ROUNDS; round++) {
    const ordered = [...found].sort((a, b) => a.start - b.start);
    const placeholders = vault.recordSecrets(ordered.map((f) => ({ secret: f.secret, ruleId: f.ruleId, source })));
    const pieces = [];
    let at = 0;
    ordered.forEach((f, i) => {
      pieces.push(current.slice(at, f.start), placeholders[i]);
      at = f.end;
      replaced.push({ placeholder: placeholders[i], ruleId: f.ruleId });
    });
    pieces.push(current.slice(at));
    current = pieces.join("");
    found = scanNow(current);
  }
  if (found.length > 0) throw new RedactionUnsettledError();
  return { text: current, findings, replaced };
}
var MAX_NESTING = 4;
function restorePlaceholders(text, vault) {
  if (!text.includes(PLACEHOLDER_PREFIX)) return { text, restored: 0 };
  const lookup = vault.lookup();
  let restored = 0;
  let out = text;
  for (let depth = 0; depth < MAX_NESTING; depth++) {
    const before = restored;
    out = out.replace(PLACEHOLDER_RE, (match) => {
      const hex = match.slice(PLACEHOLDER_PREFIX.length);
      for (const len of PLACEHOLDER_LENGTHS) {
        if (hex.length < len) continue;
        const secret = lookup(PLACEHOLDER_PREFIX + hex.slice(0, len));
        if (secret === void 0) continue;
        restored++;
        return secret + hex.slice(len);
      }
      return match;
    });
    if (restored === before || !out.includes(PLACEHOLDER_PREFIX)) break;
  }
  return { text: out, restored };
}

// src/hooks/claude-code.ts
init_paths();
init_vault();

// src/hooks/policy.ts
init_paths();
import { basename as basename4, relative as relative3, resolve as resolve5 } from "path";
init_shell_paths();
function touchesOnly(call, file, cwd) {
  if (call.kind !== "read" && call.kind !== "write" && call.kind !== "patch") return false;
  return call.paths.length > 0 && call.paths.every((p) => canonical(resolve5(cwd, expandHome(p))) === canonical(file));
}
var GUARDED = /* @__PURE__ */ new Set(["disable", "allow", "uninstall", "trust", "vault clear", "verifier on", "verifier off", "verifier fetch"]);
function tamperReason(call, cwd, analysis) {
  if (analysis) {
    for (const argv of analysis.commands) {
      const verb = secretgateInvocation(argv);
      if (verb && GUARDED.has(verb.replace(/^\?/, ""))) {
        return verb.startsWith("?") ? `this runs a program named by a variable with \`${verb.slice(1)}\` \u2014 it may be secretgate, and changing what secretgate protects is your call, not the agent's` : `this runs \`secretgate ${verb}\`, which changes what secretgate protects \u2014 that is your call, not the agent's`;
      }
    }
    for (const ref of analysis.refs) {
      if (ref.kind !== "list" && mayModify(ref) && isPolicyFile(canonical(ref.path), cwd))
        return `this command may change '${ref.raw}', which configures secretgate or its hooks`;
    }
    return void 0;
  }
  if (call.kind === "write" || call.kind === "patch") {
    for (const p of call.paths)
      if (isPolicyFile(canonical(resolve5(cwd, expandHome(p))), cwd)) return `this edits '${p}', which configures secretgate or its hooks`;
  }
  return void 0;
}
function patternLooksSensitive(pattern, root, allowlist, cwd) {
  const name = basename4(pattern);
  for (const probe of [name.replace(/[*?]/g, ""), name.replace(/[*?]/g, "x")]) {
    if (probe && sensitivePathMatch(resolve5(cwd, expandHome(root), probe), allowlist, cwd)) return pattern;
  }
  return void 0;
}
function sensitiveReason(call, cfg, cwd, analysis) {
  const deny2 = (target, hit) => `secretgate: '${target}' looks sensitive (${hit}); its content must not enter the model. If the agent needs a value from it, reference it as an env var instead \u2014 or allow the file with \`secretgate allow --path '${target}'\`.`;
  switch (call.kind) {
    case "read":
    case "other":
      for (const p of call.paths) {
        const hit = sensitivePathMatch(p, cfg.allowlist, cwd);
        if (hit) return deny2(p, hit);
      }
      return void 0;
    case "search": {
      if (!call.content) return void 0;
      for (const p of call.paths) {
        const hit = sensitivePathMatch(p, cfg.allowlist, cwd);
        if (hit) return deny2(p, hit);
      }
      const pattern = call.pattern ? patternLooksSensitive(call.pattern, call.searchRoot ?? ".", cfg.allowlist, cwd) : void 0;
      return pattern ? deny2(pattern, "search pattern naming sensitive files") : void 0;
    }
    case "shell": {
      if (!analysis) return void 0;
      const base = shellCwd(call, cwd);
      const hit = sensitiveShellRead(analysis, cfg.allowlist, base);
      if (!hit) return void 0;
      if (hit.tooMany)
        return `secretgate: this command reads every file under '${hit.raw}', too many to check for sensitive ones (over ${TREE_LIMIT}). Narrow it to a subdirectory, or exclude what it does not need.`;
      if (hit.below)
        return `secretgate: this command reads everything under '${hit.raw}', including '${relative3(base, hit.below) || hit.below}', which looks sensitive. Its content must not enter the model \u2014 narrow the command, or exclude that file.`;
      return `secretgate: this command reads '${hit.raw}', which looks sensitive. Its content must not enter the model.`;
    }
    default:
      return void 0;
  }
}
var shellCwd = (call, cwd) => call.workdir ? resolve5(cwd, expandHome(call.workdir)) : cwd;
function preToolPolicy(call, cfg, cwd, opts) {
  return withPathCache(() => {
    if (cfg.error && !touchesOnly(call, cfg.error.file, cwd)) {
      return {
        action: "deny",
        reason: `secretgate: ${cfg.error.file} is invalid (${cfg.error.message}). Tool calls are refused until it is fixed, because it may declare a scope. Fix it yourself, or let the agent edit it (you will be asked to approve).`
      };
    }
    const analysis = call.kind === "shell" && call.command !== void 0 ? analyzeShell(call.command, { cwd: shellCwd(call, cwd) }) : void 0;
    const scope = toolCallScopeViolation(cfg.scopes, call, cwd, analysis);
    if (scope) return { action: "deny", reason: scope };
    const tamper = tamperReason(call, cwd, analysis);
    if (tamper) return { action: "ask", reason: `secretgate: ${tamper}. Approve only if you asked for it.` };
    if (opts.disabled) return void 0;
    const sensitive = sensitiveReason(call, cfg, cwd, analysis);
    if (sensitive) return { action: "deny", reason: sensitive };
    return void 0;
  });
}

// src/hooks/scan-budget.ts
var SCAN_CAP = 2 * 1024 * 1024;
var SCAN_DEADLINE_MS = 5e3;
var deadlineOverride;
function scanDeadlineMs() {
  return deadlineOverride ?? SCAN_DEADLINE_MS;
}
function isBinaryField(key, value, parent) {
  const media = ["image", "audio"].includes(parent.type ?? "");
  if ((key === "data" || key === "base64") && media) return isAttachmentPayload(value, parent.mimeType ?? parent.mime);
  if ((key === "url" || key === "uri") && typeof value === "string") {
    const m = /^data:((?:image|audio)\/[^;,]*)(?:;[^;,]*)*;base64,/.exec(value);
    return m !== null && isAttachmentPayload(value.slice(m[0].length), m[1]);
  }
  if (key === "content" && parent.encoding === "base64" && typeof parent.mime === "string" && /^(image|audio)\//.test(parent.mime))
    return isAttachmentPayload(value, parent.mime);
  return false;
}
var ascii = (text) => [...text].map((c) => c.charCodeAt(0));
var SIGNATURES = [
  [[0, [137, ...ascii("PNG\r\n"), 26, 10]]],
  [[0, [255, 216, 255]]],
  // JPEG
  [[0, ascii("GIF87a")]],
  [[0, ascii("GIF89a")]],
  [
    [0, ascii("RIFF")],
    [8, ascii("WEBP")]
  ],
  [
    [0, ascii("RIFF")],
    [8, ascii("WAVE")]
  ],
  [
    [0, ascii("FORM")],
    [8, ascii("AIF")]
  ],
  [[0, [73, 73, 42, 0]]],
  // TIFF
  [[0, [77, 77, 0, 42]]],
  [[4, ascii("ftyp")]],
  // HEIC, AVIF, MP4, M4A
  [[0, [0, 0, 1, 0]]],
  // ICO
  [[0, ascii("8BPS")]],
  [[0, ascii("OggS")]],
  [[0, ascii("fLaC")]],
  [[0, ascii("ID3")]],
  [[0, ascii("MThd")]],
  [[0, [26, 69, 223, 163]]]
  // WebM, Matroska
];
var SIGNATURES_BY_TYPE = [
  [/^image\/(?:x-)?(?:ms-)?bmp$/, ascii("BM")],
  [/^image\/jxl$/, [255, 10]],
  [/^audio\/(?:mpeg|mp3|aac|aacp)$/, [255, 224], 224]
  // frame sync: 11 set bits
];
function hasSignature(head, declared) {
  const at = (offset, bytes) => bytes.every((b, i2) => head[offset + i2] === b);
  if (SIGNATURES.some((parts) => parts.every(([offset, bytes]) => at(offset, bytes)))) return true;
  for (const [type, bytes, mask] of SIGNATURES_BY_TYPE) {
    if (!type.test(declared)) continue;
    if (mask === void 0 ? at(0, bytes) : head[0] === bytes[0] && ((head[1] ?? 0) & mask) === bytes[1]) return true;
  }
  let i = at(0, [239, 187, 191]) ? 3 : 0;
  while (i < 1024 && [0, 9, 10, 12, 13, 32].includes(head[i] ?? -1)) i++;
  return at(i, ascii("%PDF-"));
}
function isAttachmentPayload(value, declared) {
  if (typeof value !== "string" || value.length < 8 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return false;
  return hasSignature(Buffer.from(value.slice(0, 1400), "base64"), typeof declared === "string" ? declared.toLowerCase() : "");
}
function eventRedactor(vault, source, allowlist, seen) {
  const deadline = performance.now() + scanDeadlineMs();
  let remaining = SCAN_CAP;
  return (text) => {
    remaining -= text.length;
    const deadlineMs = deadline - performance.now();
    if (remaining < 0 || deadlineMs <= 0) throw new Error("scan budget exceeded");
    const t0 = performance.now();
    const r = redactText(text, vault, source, { allowlist, deadlineMs });
    seen?.(text, r, performance.now() - t0);
    return r.text;
  };
}
function resultScanner(allowlist, deadline) {
  let remaining = SCAN_CAP;
  return (text) => {
    remaining -= text.length;
    const deadlineMs = deadline - performance.now();
    if (remaining < 0 || deadlineMs <= 0) throw new Error("scan budget exceeded");
    return scan(text, { allowlist, deadlineMs, pragmas: false });
  };
}

// src/hooks/stopped-session.ts
init_vault();
import { createHash as createHash3 } from "crypto";
import { existsSync as existsSync3, mkdirSync as mkdirSync4, writeFileSync } from "fs";
import { join as join8 } from "path";
function stoppedPath(session) {
  return join8(defaultVaultHome(), "stopped-sessions", createHash3("sha256").update(session).digest("hex"));
}
function isStoppedSession(session) {
  return typeof session === "string" && existsSync3(stoppedPath(session));
}
function stopSession(session) {
  if (typeof session !== "string" || !session) return;
  mkdirSync4(join8(defaultVaultHome(), "stopped-sessions"), { recursive: true, mode: 448 });
  writeFileSync(stoppedPath(session), "unscannable tool result\n", { mode: 384 });
}

// src/hooks/tool-call.ts
var SHELL = /* @__PURE__ */ new Set(["bash", "shell", "exec", "exec_command", "local_shell", "localshell", "run_command", "container.exec", "unified_exec"]);
var READ = /* @__PURE__ */ new Set(["read", "read_file", "view", "open_file", "notebookread", "cat"]);
var WRITE = /* @__PURE__ */ new Set(["write", "write_file", "create_file", "edit", "multiedit", "notebookedit", "str_replace", "str_replace_editor", "edit_file"]);
var PATCH = /* @__PURE__ */ new Set(["apply_patch", "patch"]);
var LIST = /* @__PURE__ */ new Set(["ls", "list", "list_dir", "list_directory"]);
var SEARCH_GLOB = /* @__PURE__ */ new Set(["glob", "find_files", "file_search"]);
var SEARCH_GREP = /* @__PURE__ */ new Set(["grep", "search", "search_files", "codesearch"]);
var str = (v) => typeof v === "string" && v.length > 0 ? v : void 0;
function patchPaths(patch) {
  const out = [];
  for (const m of patch.matchAll(/^\*\*\* (?:Add File|Update File|Delete File|Move to): *(.+?) *$/gm)) out.push(m[1]);
  return out;
}
function filePaths(input) {
  const out = [];
  for (const key of [
    "file_path",
    "filePath",
    "path",
    "notebook_path",
    "notebookPath",
    "target_file",
    "file",
    "source",
    "destination",
    "src",
    "dest",
    "from",
    "to",
    "sourcePath",
    "destinationPath",
    "old_path",
    "new_path"
  ]) {
    const v = str(input[key]);
    if (v) out.push(v);
  }
  for (const key of ["paths", "file_paths", "filePaths"]) {
    if (Array.isArray(input[key])) {
      for (const v of input[key]) if (str(v)) out.push(v);
    }
  }
  if (Array.isArray(input.edits)) {
    for (const e of input.edits) if (e && typeof e === "object" && str(e.file_path ?? e.filePath)) out.push(e.file_path ?? e.filePath);
  }
  return [...new Set(out)];
}
function patchText(input) {
  for (const key of ["patchText", "patch", "input", "command", "diff"]) {
    const v = input[key];
    if (typeof v === "string" && v.includes("*** ")) return v;
  }
  return void 0;
}
function extractToolCall(toolName, toolInput) {
  const name = toolName.toLowerCase().replace(/^functions\./, "").replace(/^mcp__.*__/, "");
  if (typeof toolInput === "string") {
    if (PATCH.has(name) || toolInput.startsWith("*** Begin Patch")) return { kind: "patch", paths: patchPaths(toolInput) };
    if (SHELL.has(name)) return { kind: "shell", paths: [], command: toolInput };
    return { kind: "other", paths: [] };
  }
  const input = toolInput && typeof toolInput === "object" ? toolInput : {};
  if (PATCH.has(name)) {
    const patch = patchText(input);
    return { kind: "patch", paths: patch ? patchPaths(patch) : filePaths(input) };
  }
  if (SHELL.has(name)) {
    const cmd = input.cmd ?? input.command;
    if (typeof cmd === "string" && /^\s*apply_patch\b/.test(cmd)) return { kind: "patch", paths: patchPaths(cmd) };
    if (Array.isArray(cmd) && cmd[0] === "apply_patch" && typeof cmd[1] === "string") return { kind: "patch", paths: patchPaths(cmd[1]) };
    const command = typeof cmd === "string" ? cmd : Array.isArray(cmd) ? cmd.map(String) : void 0;
    return { kind: "shell", paths: [], command, workdir: str(input.workdir) ?? str(input.cwd) };
  }
  if (READ.has(name)) return { kind: "read", paths: filePaths(input) };
  if (WRITE.has(name)) return { kind: "write", paths: filePaths(input) };
  if (LIST.has(name)) return { kind: "list", paths: filePaths(input) };
  if (SEARCH_GLOB.has(name) || SEARCH_GREP.has(name)) {
    const root = str(input.path) ?? str(input.directory) ?? str(input.dir);
    const pattern = SEARCH_GLOB.has(name) ? str(input.pattern) ?? str(input.glob) : str(input.glob) ?? str(input.include);
    return { kind: "search", paths: root ? [root] : [], searchRoot: root, pattern, content: SEARCH_GREP.has(name) };
  }
  return { kind: "other", paths: filePaths(input) };
}

// src/hooks/walk.ts
function mapStrings(value, fn, skip, fnKey = fn) {
  let changed = false;
  const map = (s) => {
    const out = fn(s);
    if (out !== s) changed = true;
    return out;
  };
  const mapKey = (s) => {
    const out = fnKey(s);
    if (out !== s) changed = true;
    return out;
  };
  if (typeof value === "string") return { value: map(value), changed };
  if (value === null || typeof value !== "object") return { value, changed };
  const root = Array.isArray(value) ? [] : {};
  const stack = [{ src: value, dest: root }];
  while (stack.length > 0) {
    const { src, dest } = stack.pop();
    if (Array.isArray(src)) {
      for (let i = 0; i < src.length; i++) {
        const v = src[i];
        if (typeof v === "string") dest[i] = map(v);
        else if (v !== null && typeof v === "object") {
          dest[i] = Array.isArray(v) ? [] : {};
          stack.push({ src: v, dest: dest[i] });
        } else dest[i] = v;
      }
    } else {
      for (const key of Object.keys(src)) {
        const mappedKey = mapKey(key);
        const v = src[key];
        if (skip?.(key, v, src)) Object.defineProperty(dest, mappedKey, { value: v, enumerable: true, configurable: true, writable: true });
        else if (typeof v === "string") Object.defineProperty(dest, mappedKey, { value: map(v), enumerable: true, configurable: true, writable: true });
        else if (v !== null && typeof v === "object") {
          dest[mappedKey] = Array.isArray(v) ? [] : {};
          stack.push({ src: v, dest: dest[mappedKey] });
        } else dest[mappedKey] = v;
      }
    }
  }
  return { value: root, changed };
}

// src/hooks/claude-code.ts
var ALLOW_TAG = "[allow-secret]";
var PASS = { stdout: "", exit: 0 };
var DEFER = { stdout: "{}", exit: 0 };
function withholdOutput(reason, input, blockFallback = false) {
  const notice = `[secretgate withheld this tool output: ${reason}]`;
  const tool = String(input?.tool_name ?? "");
  let replacement;
  if (tool === "Bash") {
    replacement = { stdout: notice, stderr: "", interrupted: false, isImage: false };
  } else if (tool === "Read" && input?.tool_response?.type === "text" && typeof input.tool_response.file?.filePath === "string") {
    replacement = { type: "text", file: { filePath: input.tool_response.file.filePath, content: notice, numLines: 1, startLine: 1, totalLines: 1 } };
  } else if (tool.startsWith("mcp__")) {
    replacement = Array.isArray(input?.tool_response) ? [{ type: "text", text: notice }] : { content: [{ type: "text", text: notice }], isError: true };
  }
  if (replacement === void 0 && blockFallback) replacement = notice;
  if (replacement === void 0) return stopTurn(reason, input?.session_id, "start a fresh session before retrying with smaller output");
  return {
    stdout: JSON.stringify({
      systemMessage: `secretgate: ${reason} \u2014 tool output withheld`,
      hookSpecificOutput: { hookEventName: "PostToolUse", updatedToolOutput: replacement }
    }),
    exit: 0
  };
}
function stopTurn(reason, session, advice) {
  try {
    stopSession(session);
  } catch {
  }
  return { stdout: JSON.stringify({ continue: false, stopReason: `secretgate: ${reason}. Processing stopped; ${advice}.` }), exit: 0 };
}
function parseOrUndefined(raw) {
  try {
    const v = JSON.parse(raw);
    return v !== null && typeof v === "object" && !Array.isArray(v) ? v : void 0;
  } catch {
    return void 0;
  }
}
var str2 = (v) => typeof v === "string" && v.length > 0 ? v : void 0;
function failClosed(event, input, blockFallback = false) {
  const reason = "secretgate could not scan this safely (invalid input, scan budget or local storage error)";
  if (event === "user-prompt-submit") return { stdout: JSON.stringify({ decision: "block", reason }), exit: 0 };
  if (event === "pre-tool-use") return deny(reason);
  if (event === "post-tool-batch") return withholdOutput(reason, { session_id: input?.session_id });
  return withholdOutput(reason, input, blockFallback);
}
function disabledResult(event, input, state, notices) {
  const load = (cwd) => {
    const cfg = loadConfig(cwd);
    return state.includesScope ? { ...cfg, scopes: [], error: void 0 } : cfg;
  };
  if (event === "pre-tool-use") {
    if (input === void 0) return DEFER;
    const cfg = load(str2(input.cwd));
    const decision = preToolPolicy(extractToolCall(String(input.tool_name ?? ""), input.tool_input), cfg, str2(input.cwd) ?? process.cwd(), { disabled: true });
    if (decision) return decision.action === "ask" ? ask(decision.reason) : deny(decision.reason);
    try {
      return restoreOnly(input, cfg);
    } catch {
      return DEFER;
    }
  }
  if (event === "user-prompt-submit") {
    const cfg = input ? load(str2(input.cwd)) : void 0;
    const outOfScope2 = cfg && input ? promptScopeViolation(cfg.scopes, String(input.prompt ?? ""), str2(input.cwd) ?? process.cwd()) : void 0;
    if (outOfScope2) return { stdout: JSON.stringify({ decision: "block", reason: outOfScope2 }), exit: 0 };
    if (!notices) return PASS;
    return {
      stdout: JSON.stringify({
        systemMessage: `secretgate is DISABLED \u2014 ${describeDisable(state)}. Prompts, tool input and tool output are NOT being scanned. Re-enable with ${state.scope === "session" ? "`/secretgate on` or `secretgate enable`" : "`secretgate enable`"}.`
      }),
      exit: 0
    };
  }
  if (event === "post-tool-use") {
    if (input === void 0 || !("tool_response" in input)) return PASS;
    const cfg = load(str2(input.cwd));
    const filtered = scopeFilter(input, cfg);
    return filtered.changed ? updatedOutput(filtered.value) : PASS;
  }
  if (event === "post-tool-batch") return PASS;
  return { stdout: "", exit: 2 };
}
async function handleClaudeCode(event, rawStdin, opts = {}) {
  const parsed = parseOrUndefined(rawStdin);
  try {
    let notice;
    if (event === "user-prompt-submit") {
      recordSession(str2(parsed?.session_id), str2(parsed?.cwd));
      const directive = typeof parsed?.prompt === "string" ? promptDirective(parsed.prompt) : void 0;
      if (directive) notice = applyPromptDirective(directive, str2(parsed?.session_id), str2(parsed?.cwd));
    }
    const withNotice = (r) => notice && opts.notices !== false ? addSystemMessage(r, notice) : r;
    const state = disableState({ cwd: str2(parsed?.cwd), sessionId: str2(parsed?.session_id) });
    if (state.disabled) return withNotice(disabledResult(event, parsed, state, opts.notices !== false && !notice));
    if (notice) return withNotice(await handleEnabled(event, rawStdin, parsed, opts));
    return await handleEnabled(event, rawStdin, parsed, opts);
  } catch {
    return failClosed(event, parsed, opts.blockFallback);
  }
}
function addSystemMessage(r, message) {
  const out = r.stdout.trim() ? JSON.parse(r.stdout) : {};
  out.systemMessage = typeof out.systemMessage === "string" ? `${message}
${out.systemMessage}` : message;
  return { stdout: JSON.stringify(out), exit: r.exit };
}
async function verifierFor(event, cfg) {
  if (!cfg.verifier.enabled || event !== "post-tool-use" && event !== "post-tool-batch") return void 0;
  try {
    return await Promise.resolve().then(() => (init_hook(), hook_exports));
  } catch {
    return void 0;
  }
}
async function handleEnabled(event, rawStdin, parsed, opts) {
  if (!opts.blockFallback && isStoppedSession(parsed?.session_id)) {
    const reason = "secretgate stopped this session after an unscannable tool result. Start a fresh session; resuming may expose the old result.";
    if (event === "user-prompt-submit") return { stdout: JSON.stringify({ decision: "block", reason }), exit: 0 };
    if (event === "pre-tool-use") return deny(reason);
    return { stdout: JSON.stringify({ continue: false, stopReason: reason }), exit: 0 };
  }
  const input = parsed ?? JSON.parse(rawStdin);
  if (input === null || typeof input !== "object") throw new Error("event is not an object");
  const carriesResults = event === "post-tool-use" || event === "post-tool-batch";
  if (!carriesResults && rawStdin.length > SCAN_CAP || input.__secretgate_unscannable) throw new Error("input exceeds scan budget");
  const cfg = loadConfig(str2(input.cwd));
  switch (event) {
    case "user-prompt-submit":
      return userPromptSubmit(input, cfg);
    case "pre-tool-use":
      return preToolUse(input, cfg);
    case "post-tool-use":
      return postToolUse(input, cfg, await verifierFor(event, cfg));
    case "post-tool-batch":
      return postToolBatch(input, cfg, await verifierFor(event, cfg));
    default:
      return { stdout: "", exit: 2 };
  }
}
function userPromptSubmit(input, cfg) {
  const prompt = String(input.prompt ?? "");
  const cwd = str2(input.cwd) ?? process.cwd();
  const outOfScope2 = promptScopeViolation(cfg.scopes, prompt, cwd);
  if (outOfScope2) return { stdout: JSON.stringify({ decision: "block", reason: outOfScope2 }), exit: 0 };
  if (prompt.includes(ALLOW_TAG)) return PASS;
  const sensitive = promptMentions(prompt, cwd).find((m) => sensitivePathMatch(m.abs, cfg.allowlist, cwd));
  if (sensitive) {
    const reason2 = `secretgate blocked this prompt: @${sensitive.raw} looks sensitive, and mentioning it would send its content to the model. Reference the values as env vars instead, allow the file with \`secretgate allow --path '${sensitive.raw}'\`, or add ${ALLOW_TAG} to send it anyway.`;
    return { stdout: JSON.stringify({ decision: "block", reason: reason2 }), exit: 0 };
  }
  const vault = new Vault();
  const r = redactText(prompt, vault, "claude-code:prompt", { allowlist: cfg.allowlist, deadlineMs: SCAN_DEADLINE_MS });
  if (r.findings.length === 0) return PASS;
  const rules = [...new Set(r.findings.map((f) => f.ruleId))].join(", ");
  const reason = [
    `secretgate blocked this prompt: detected ${rules}.`,
    "",
    "A redacted copy you can resend (placeholders map to your real values locally and will be restored when written to files):",
    "",
    r.text,
    "",
    `To send the original anyway, add ${ALLOW_TAG} to your prompt. To permanently allow a value: \`secretgate allow <value>\`.`
  ].join("\n");
  return { stdout: JSON.stringify({ decision: "block", reason }), exit: 0 };
}
function deny(reason) {
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason }
    }),
    exit: 0
  };
}
function ask(reason) {
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: reason }
    }),
    exit: 0
  };
}
function normalizeToolName(name) {
  switch (name.toLowerCase()) {
    case "bash":
    case "shell":
    case "exec":
    case "exec_command":
    case "local_shell":
    case "localshell":
    case "run_command":
      return "Bash";
    case "write":
    case "write_file":
    case "create_file":
      return "Write";
    case "edit":
    case "multiedit":
    case "notebookedit":
    case "str_replace":
    case "str_replace_editor":
    case "edit_file":
    case "apply_patch":
    case "patch":
      return "Edit";
    default:
      return name;
  }
}
var RESTORE_TOOLS = /* @__PURE__ */ new Set(["Write", "Edit"]);
function preToolUse(input, cfg) {
  const cwd = str2(input.cwd) ?? process.cwd();
  const decision = preToolPolicy(extractToolCall(String(input.tool_name ?? ""), input.tool_input), cfg, cwd, { disabled: false });
  if (decision?.action === "deny") return deny(decision.reason);
  if (decision?.action === "ask") return ask(decision.reason);
  return restoreOnly(input, cfg);
}
function restoreOnly(input, cfg) {
  const toolName = normalizeToolName(String(input.tool_name ?? ""));
  const toolInput = input.tool_input ?? {};
  if (!RESTORE_TOOLS.has(toolName) && !(toolName === "Bash" && cfg.restoreBash)) return DEFER;
  const vault = new Vault();
  const { value, changed } = mapStrings(toolInput, (s) => restorePlaceholders(s, vault).text);
  if (!changed) return DEFER;
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: value }
    }),
    exit: 0
  };
}
function scopeFilter(input, cfg) {
  if (cfg.scopes.length === 0) return { value: input.tool_response, changed: false };
  const call = extractToolCall(String(input.tool_name ?? ""), input.tool_input);
  if (call.kind !== "search" && call.kind !== "list") return { value: input.tool_response, changed: false };
  return filterSearchOutput(cfg.scopes, input.tool_response, str2(input.cwd) ?? process.cwd());
}
function updatedOutput(value) {
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: "PostToolUse", updatedToolOutput: value }
    }),
    exit: 0
  };
}
function postToolUse(input, cfg, lib) {
  if (!("tool_response" in input)) return PASS;
  const toolName = String(input.tool_name ?? "");
  const filtered = scopeFilter(input, cfg);
  const vault = new Vault();
  const response = input.tool_response;
  const attachment = toolName === "Read" && (response?.type === "image" || response?.type === "pdf") ? response.file : void 0;
  const mediaType = response?.type === "pdf" ? "application/pdf" : attachment?.type;
  const skip = (key, v, parent) => isBinaryField(key, v, parent) || attachment !== void 0 && parent === attachment && key === "base64" && isAttachmentPayload(v, mediaType);
  const seen = [];
  const first = /* @__PURE__ */ new Map();
  const keys = /* @__PURE__ */ new Map();
  let inKey = false;
  const source = `claude-code:${toolName}`;
  const remember = lib ? (s, r, ms) => {
    if (inKey) keys.set(s, r.text);
    else {
      seen.push({ text: s, findings: r.findings });
      first.set(s, { text: r.text, ms });
    }
  } : void 0;
  const redact = eventRedactor(vault, source, cfg.allowlist, remember);
  const redactKey = (k) => {
    inKey = true;
    try {
      return redact(k);
    } finally {
      inKey = false;
    }
  };
  let { value, changed } = lib ? mapStrings(filtered.value, redact, skip, redactKey) : mapStrings(filtered.value, redact, skip);
  if (lib) {
    const debug = lib.debugFromEnv();
    const path = toolName === "Read" ? lib.repositoryPath(input.tool_input?.file_path, str2(input.cwd) ?? process.cwd()) : void 0;
    const v = lib.verifyStrings(seen, {
      config: cfg.verifier,
      allowlist: cfg.allowlist,
      ...path !== void 0 ? { path } : {},
      ...debug ? { debug } : {},
      label: "PostToolUse"
    });
    const answered = /* @__PURE__ */ new Map();
    let late = 0;
    const valueOut = (s) => {
      const known = answered.get(s);
      if (known !== void 0) return known;
      const pass = first.get(s);
      let out = pass?.text ?? s;
      const extra = v.extra.get(s);
      if (extra && pass !== void 0) {
        const left = v.deadline - lib.verifierNow();
        if (left > 0 && pass.ms <= left) {
          try {
            out = redactText(s, vault, source, { allowlist: cfg.allowlist, deadlineMs: left }, () => extra).text;
          } catch {
            late++;
          }
        } else late++;
      }
      answered.set(s, out);
      return out;
    };
    if (v.extra.size > 0) {
      const ms = (s) => first.get(s)?.ms ?? Number.POSITIVE_INFINITY;
      for (const s of [...v.extra.keys()].sort((a, b) => ms(a) - ms(b))) valueOut(s);
      const again = mapStrings(filtered.value, valueOut, skip, (k) => keys.get(k) ?? k);
      value = again.value;
      changed ||= again.changed;
      if (late > 0) debug?.(`PostToolUse: the event's deadline left ${late} string(s) with the rules' redaction only`);
    } else for (const [s, p] of first) answered.set(s, p.text);
    if (v.completed) lib.recordHandled(input.session_id, [...answered.values()]);
  }
  if (!changed && !filtered.changed) return PASS;
  return updatedOutput(value);
}
function postToolBatch(input, cfg, lib) {
  const calls = Array.isArray(input.tool_calls) ? input.tool_calls : [];
  const deadline = performance.now() + scanDeadlineMs();
  const tools = /* @__PURE__ */ new Set();
  const rules = /* @__PURE__ */ new Set();
  const results = [];
  for (const call of calls) {
    if (call === null || typeof call !== "object" || !("tool_response" in call)) continue;
    const findings = resultScanner(cfg.allowlist, deadline);
    const tool = String(call.tool_name ?? "a tool");
    const strings2 = [];
    results.push({ tool, strings: strings2 });
    const blocks = Array.isArray(call.tool_response) ? call.tool_response : [];
    const sources = /* @__PURE__ */ new Set();
    for (const b of blocks)
      if ((b?.type === "image" || b?.type === "document") && b.source?.type === "base64") sources.add(b.source);
    const scanned = (s) => {
      for (const f of findings(s)) {
        rules.add(f.ruleId);
        tools.add(tool);
      }
      return s;
    };
    mapStrings(
      call.tool_response,
      (s) => {
        strings2.push(s);
        return scanned(s);
      },
      (key, v, parent) => isBinaryField(key, v, parent) || key === "data" && sources.has(parent) && isAttachmentPayload(v, parent.media_type),
      scanned
    );
  }
  if (rules.size === 0) return lib ? verifierBatchReport(results, cfg, lib, input.session_id) : PASS;
  return stopTurn(
    `the result of ${[...tools].join(", ")} still holds a secret (${[...rules].join(", ")}) on its way to the model. A hook can rewrite the output of a successful call only: this is the output of a call that failed (a command that exits non-zero, a tool error), or one whose redacted output Claude Code did not apply`,
    input.session_id,
    "that result stays in this session's transcript, so start a fresh session (if the value is not a secret, `secretgate allow` it first)"
  );
}
function verifierBatchReport(results, cfg, lib, session) {
  const handled = lib.takeHandled(session);
  const debug = lib.debugFromEnv();
  const seen = results.flatMap(({ strings: strings2 }) => strings2.filter((s) => !handled(s)).map((text) => ({ text, findings: [] })));
  const v = lib.verifyStrings(seen, { config: cfg.verifier, allowlist: cfg.allowlist, ...debug ? { debug } : {}, label: "PostToolBatch" });
  const tools = new Set(results.filter(({ strings: strings2 }) => strings2.some((s) => v.extra.has(s))).map(({ tool }) => tool));
  if (tools.size === 0) return PASS;
  return {
    stdout: JSON.stringify({
      systemMessage: `secretgate: the experimental verifier (${lib.VERIFIER_RULE_ID}) judges that the result of ${[...tools].join(", ")} holds a credential the rules did not flag, and it reached the model as the tool printed it: a hook can rewrite the output of a successful call only (this one failed, or its output was not replaced). It was NOT redacted. Check the value and rotate it if it is real; the verifier is a model and can be wrong (secretgate verifier status).`
    }),
    exit: 0
  };
}

// src/hooks/codex.ts
async function handleCodex(event, rawStdin) {
  const r = await handleClaudeCode(event, rawStdin, { notices: false, blockFallback: true });
  if (event === "pre-tool-use" && r.stdout.trim()) {
    const output = JSON.parse(r.stdout);
    if (output.hookSpecificOutput?.permissionDecision === "ask") {
      output.hookSpecificOutput.permissionDecision = "deny";
      output.hookSpecificOutput.permissionDecisionReason += " Codex cannot ask for approval from a hook, so this was refused: run the command yourself if you meant it.";
      return { ...r, stdout: JSON.stringify(output) };
    }
    if (output.hookSpecificOutput?.updatedInput !== void 0) {
      output.hookSpecificOutput.permissionDecision = "allow";
      return { ...r, stdout: JSON.stringify(output) };
    }
  }
  if (event === "post-tool-use") {
    if (!r.stdout.trim()) return r;
    const output = JSON.parse(r.stdout);
    const replacement = output.continue === false ? "[secretgate withheld this tool output: it could not be scanned safely]" : output.hookSpecificOutput?.updatedToolOutput;
    if (replacement === void 0) return { stdout: "", exit: r.exit };
    const shell = replacement;
    const text = typeof replacement === "string" ? replacement : shell && typeof shell === "object" && typeof shell.stdout === "string" ? `${shell.stdout}${typeof shell.stderr === "string" && shell.stderr ? `
[stderr]
${shell.stderr}` : ""}` : JSON.stringify(replacement);
    return {
      stdout: JSON.stringify({
        decision: "block",
        reason: `secretgate replaced the original tool result with this locally redacted output:

${text}`
      }),
      exit: 0
    };
  }
  return r === DEFER ? { stdout: "", exit: 0 } : r;
}

// src/install/allow-store.ts
init_main();
init_config2();
init_fs_atomic();
import { mkdirSync as mkdirSync7, readFileSync as readFileSync7 } from "fs";
import { dirname as dirname8 } from "path";
var AllowlistFileError = class extends Error {
};
var KEYS = ["sha256", "rules", "paths"];
function writeAllow(add) {
  const path = allowlistPath();
  mkdirSync7(dirname8(path), { recursive: true, mode: 448 });
  let text;
  try {
    text = readFileSync7(path, "utf8");
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
    text = "";
  }
  if (text.trim() === "") text = "{}\n";
  const errors = [];
  const current = parse2(text, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length > 0) {
    const line = text.slice(0, errors[0].offset).split("\n").length;
    throw new AllowlistFileError(`${path} is not valid JSON (${printParseErrorCode(errors[0].error)} at line ${line}) \u2014 fix it by hand, nothing was written`);
  }
  if (current === null || typeof current !== "object" || Array.isArray(current)) {
    throw new AllowlistFileError(`${path} must be a JSON object \u2014 fix it by hand, nothing was written`);
  }
  const existing = current;
  const merged = {};
  for (const key of KEYS) {
    const before = existing[key];
    if (before !== void 0 && !(Array.isArray(before) && before.every((v) => typeof v === "string"))) {
      throw new AllowlistFileError(`${path}: "${key}" must be an array of strings \u2014 fix it by hand, nothing was written`);
    }
    const list = before ?? [];
    const next = [.../* @__PURE__ */ new Set([...list, ...add[key] ?? []])];
    merged[key] = next;
    if (next.length !== list.length) {
      text = applyEdits(text, modify(text, [key], next, { formattingOptions: { insertSpaces: true, tabSize: 2, eol: "\n" } }));
    }
  }
  writeFileAtomic(path, text, 384);
  return merged;
}

// src/install/hook-marker.ts
var EVENT_ARGS = "(?:user-prompt-submit|pre-tool-use|post-tool-use|post-tool-batch)";
function isSecretgateHook(command, agent) {
  return typeof command === "string" && new RegExp(`(?:^|\\s)hook\\s+${agent}\\s+${EVENT_ARGS}(?:\\s|$)`).test(command);
}

// src/install/json-merge.ts
init_fs_atomic();
init_paths();
import { copyFileSync as copyFileSync2, existsSync as existsSync5, readdirSync as readdirSync3, readFileSync as readFileSync8, rmSync as rmSync5 } from "fs";
import { basename as basename7, dirname as dirname9, join as join12 } from "path";
var SettingsParseError = class extends Error {
  constructor(path, cause) {
    super(`refusing to edit ${path}: it is not valid JSON (${cause}). Fix it manually, then re-run.`);
    this.path = path;
    this.name = "SettingsParseError";
  }
  path;
};
var SettingsLinkError = class extends Error {
  constructor(path, target, why) {
    super(
      `refusing to edit ${path}: through a symbolic link it resolves to ${target}, ${why}. Replace the link with a regular file (or point it at a settings file inside that directory), then re-run.`
    );
    this.path = path;
    this.name = "SettingsLinkError";
  }
  path;
};
var SETTINGS_DIRS = /* @__PURE__ */ new Set([".claude", ".codex", "opencode"]);
function assertWithin(path, roots) {
  const real = canonical(path);
  if (!roots.some((root) => covers(root, real)))
    throw new SettingsLinkError(path, real, `outside ${roots[0] ?? dirname9(path)} (secretgate only writes through a link that stays inside that directory)`);
  if (basename7(real).toLowerCase() !== basename7(path).toLowerCase() && !dirname9(real).split(/[\\/]/).some((segment) => SETTINGS_DIRS.has(segment)))
    throw new SettingsLinkError(path, real, `which is not a settings file (another name than ${basename7(path)}, and not in a directory of the agent's own)`);
}
function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0).map(([key, child]) => [key, canonicalize(child)])
    );
  }
  return value;
}
var stableStringify = (v) => JSON.stringify(canonicalize(v));
function editJsonFile(path, mutate, opts = {}) {
  assertWithin(path, opts.within ?? [dirname9(path)]);
  let original;
  let obj = {};
  if (existsSync5(path)) {
    original = readFileSync8(path, "utf8");
    if (original.trim() !== "") {
      try {
        obj = JSON.parse(original);
      } catch (err) {
        throw new SettingsParseError(path, err instanceof Error ? err.message : "parse error");
      }
      if (obj === null || typeof obj !== "object" || Array.isArray(obj)) {
        throw new SettingsParseError(path, "top level is not an object");
      }
    }
  }
  const mutated = structuredClone(obj);
  mutate(mutated);
  const next = `${JSON.stringify(mutated, null, 2)}
`;
  if (stableStringify(obj) === stableStringify(mutated)) {
    return { path, changed: false };
  }
  let backupPath;
  if (original !== void 0) {
    const stamp = (/* @__PURE__ */ new Date()).toISOString().replaceAll(/[:.]/g, "-");
    backupPath = `${path}.secretgate-backup-${stamp}`;
    if (opts.latestBackupOnly) {
      const prefix = `${basename7(path)}.secretgate-backup-`;
      for (const f of readdirSync3(dirname9(path))) if (f.startsWith(prefix)) rmSync5(join12(dirname9(path), f), { force: true });
    }
    copyFileSync2(path, backupPath);
  }
  rewriteFileAtomic(path, next);
  return { path, changed: true, backupPath };
}

// src/install/claude-code.ts
import { existsSync as existsSync6, readFileSync as readFileSync9, rmSync as rmSync6 } from "fs";
import { dirname as dirname10 } from "path";
var CC_DENY_RULES = [
  "Read(**/.env)",
  "Read(**/.env.local)",
  "Read(**/.env.*.local)",
  "Read(**/.envrc)",
  "Read(**/.dev.vars)",
  "Read(~/.aws/**)",
  "Read(**/.aws/**)",
  "Read(~/.ssh/**)",
  "Read(**/.ssh/**)",
  "Read(~/.kube/config)",
  "Read(**/.kube/config)",
  "Read(**/.netrc)",
  "Read(**/.npmrc)",
  "Read(**/.docker/config.json)",
  "Read(**/.git-credentials)",
  "Read(**/.pgpass)",
  "Read(**/.pypirc)",
  "Read(~/.secretgate/vault.json)"
];
var RETIRED_DENY_RULES = [
  "Read(**/*.pem)",
  "Read(**/*.key)",
  "Read(**/id_rsa*)",
  "Read(**/id_ed25519*)",
  "Read(**/id_ecdsa*)",
  "Read(**/credentials.json)",
  "Read(**/*.p12)",
  "Read(**/*.pfx)",
  "Read(**/*.tfstate)"
];
var LEGACY_DENY_RULES = [
  "Read(**/.env)",
  "Read(**/.env.local)",
  "Read(**/.env.*.local)",
  "Read(**/*.pem)",
  "Read(**/*.key)",
  "Read(**/id_rsa*)",
  "Read(**/id_ed25519*)",
  "Read(**/id_ecdsa*)",
  "Read(~/.aws/**)",
  "Read(**/.aws/**)",
  "Read(~/.ssh/**)",
  "Read(**/.ssh/**)",
  "Read(~/.kube/config)",
  "Read(**/.kube/config)",
  "Read(**/.netrc)",
  "Read(**/.npmrc)",
  "Read(**/.docker/config.json)",
  "Read(**/credentials.json)"
];
var LEGACY_KEPT_RULES = LEGACY_DENY_RULES.filter((r) => CC_DENY_RULES.includes(r));
function unrecordedLegacyRules(deny2, recorded) {
  if (recorded === void 0) return LEGACY_DENY_RULES.every((r) => deny2.includes(r)) ? LEGACY_DENY_RULES : [];
  return LEGACY_KEPT_RULES.every((r) => deny2.includes(r) && !recorded.includes(r)) ? LEGACY_KEPT_RULES : [];
}
function retiredRulesToRemove(deny2, owned) {
  const legacyInstall = LEGACY_DENY_RULES.every((r) => deny2.includes(r));
  return RETIRED_DENY_RULES.filter((r) => deny2.includes(r) && (owned.includes(r) || legacyInstall));
}
var PRE_TOOL_MATCHER = "Read|Grep|Glob|LS|Edit|Write|MultiEdit|NotebookEdit|NotebookRead|Bash|mcp__.*";
var BATCH_HOOK_MIN_VERSION = "2.1.101";
function claudeCodeVersionOf(output) {
  const m = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?: \(Claude Code\))?$/.exec((output ?? "").trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : void 0;
}
function claudeCodeTakesBatchHook(version) {
  const have = claudeCodeVersionOf(version);
  if (!have) return false;
  const need = BATCH_HOOK_MIN_VERSION.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (have[i] !== need[i]) return have[i] > need[i];
  return true;
}
var EVENTS = [
  { event: "UserPromptSubmit", arg: "user-prompt-submit" },
  { event: "PreToolUse", arg: "pre-tool-use", matcher: PRE_TOOL_MATCHER },
  { event: "PostToolUse", arg: "post-tool-use", matcher: "*" },
  { event: "PostToolBatch", arg: "post-tool-batch", recent: true }
];
function claudeCodeMatcherCurrent(settings) {
  const groups = settings?.hooks?.PreToolUse;
  if (!Array.isArray(groups)) return false;
  return groups.some((g) => g.matcher === PRE_TOOL_MATCHER && (g.hooks ?? []).some((h) => isSecretgateHook(h.command, "claude-code")));
}
function claudeCodeBatchHookWired(settings) {
  const groups = settings?.hooks?.PostToolBatch;
  return Array.isArray(groups) && groups.some((g) => (g.hooks ?? []).some((h) => isSecretgateHook(h.command, "claude-code")));
}
function withoutOurGroups(groups) {
  if (!Array.isArray(groups)) return [];
  return groups.map((g) => ({ ...g, hooks: (g.hooks ?? []).filter((h) => !isSecretgateHook(h.command, "claude-code")) })).filter((g) => g.hooks.length > 0);
}
function settingsTree(settingsPath, root) {
  const ownershipPath = `${settingsPath}.secretgate-ownership.json`;
  const within = [root ?? dirname10(dirname10(settingsPath))];
  assertWithin(settingsPath, within);
  assertWithin(ownershipPath, within);
  return { ownershipPath, within };
}
function installClaudeCode({ settingsPath, command, root, claudeVersion }) {
  const recentEvents = claudeCodeTakesBatchHook(claudeVersion);
  const { ownershipPath, within } = settingsTree(settingsPath, root);
  const previous = existsSync6(ownershipPath) ? JSON.parse(readFileSync9(ownershipPath, "utf8")) : {};
  const added = [];
  const adopted = [];
  const report = editJsonFile(
    settingsPath,
    (s) => {
      s.hooks ??= {};
      for (const { event, arg, matcher, recent } of EVENTS) {
        const kept = withoutOurGroups(s.hooks[event]);
        if (recent && !recentEvents) {
          if (kept.length > 0) s.hooks[event] = kept;
          else delete s.hooks[event];
          continue;
        }
        const group = { hooks: [{ type: "command", command: `${command} hook claude-code ${arg}`, timeout: 30 }] };
        if (matcher) group.matcher = matcher;
        s.hooks[event] = [...kept, group];
      }
      s.permissions ??= {};
      const current = Array.isArray(s.permissions.deny) ? s.permissions.deny : [];
      const owned = previous.deny ?? [];
      const retired = /* @__PURE__ */ new Set([...owned.filter((r) => !CC_DENY_RULES.includes(r)), ...retiredRulesToRemove(current, owned)]);
      const deny2 = current.filter((r) => !retired.has(r));
      added.push(...CC_DENY_RULES.filter((r) => !deny2.includes(r)));
      adopted.push(...unrecordedLegacyRules(current, previous.deny));
      s.permissions.deny = [...deny2, ...added];
    },
    { within }
  );
  editJsonFile(
    ownershipPath,
    (state) => {
      state.deny = [.../* @__PURE__ */ new Set([...previous.deny ?? [], ...added, ...adopted])].filter((r) => CC_DENY_RULES.includes(r));
    },
    { latestBackupOnly: true, within }
  );
  return report;
}
function uninstallClaudeCode({ settingsPath, root }) {
  const { ownershipPath, within } = settingsTree(settingsPath, root);
  const recorded = existsSync6(ownershipPath) ? JSON.parse(readFileSync9(ownershipPath, "utf8")).deny ?? [] : void 0;
  const report = editJsonFile(
    settingsPath,
    (s) => {
      if (s.hooks && typeof s.hooks === "object") {
        for (const { event } of EVENTS) {
          const kept = withoutOurGroups(s.hooks[event]);
          if (kept.length > 0) s.hooks[event] = kept;
          else delete s.hooks[event];
        }
        if (Object.keys(s.hooks).length === 0) delete s.hooks;
      }
      if (Array.isArray(s.permissions?.deny)) {
        const deny2 = s.permissions.deny;
        const owned = [...recorded ?? [], ...unrecordedLegacyRules(deny2, recorded)];
        s.permissions.deny = deny2.filter((r) => !(typeof r === "string" && owned.includes(r)));
        if (s.permissions.deny.length === 0) delete s.permissions.deny;
        if (Object.keys(s.permissions).length === 0) delete s.permissions;
      }
    },
    { within }
  );
  if (existsSync6(ownershipPath)) rmSync6(ownershipPath);
  return report;
}

// src/install/codex.ts
init_fs_atomic();
import { createHash as createHash5 } from "crypto";
import { copyFileSync as copyFileSync3, existsSync as existsSync7, mkdirSync as mkdirSync8, readFileSync as readFileSync10, realpathSync as realpathSync4 } from "fs";
import { homedir as homedir6 } from "os";
import { dirname as dirname11, join as join13, resolve as resolve7 } from "path";

// src/install/toml-touch.ts
var BLOCK_START = "# >>> secretgate managed >>>";
var BLOCK_END = "# <<< secretgate managed <<<";
var OUR_LINE = "hooks = true # secretgate";
var OUR_DOTTED = "features.hooks = true # secretgate";
var INLINE_MARK = "# secretgate: hooks";
var MANUAL_SNIPPET = `[features]
hooks = true`;
var FEATURES_HEADER = /^\s*\[\s*features\s*\]\s*(?:#.*)?$/;
var TABLE_HEADER = /^\s*\[/;
var ROOT_DOTTED = /^\s*(?:features|"features")\s*\.\s*([A-Za-z0-9_-]+|"[^"]*")\s*=\s*(.*)$/;
var ROOT_INLINE = /^(\s*(?:features|"features")\s*=\s*\{)(.*)\}\s*(#.*)?$/;
var HOOKS_KEY = /(?:^|,)\s*hooks\s*=\s*(\S+?)\s*(?:,|$)/;
function splitLines(content) {
  return { lines: content.split(/\r?\n/), eol: content.includes("\r\n") ? "\r\n" : "\n" };
}
function featuresTableRange(lines) {
  const start = lines.findIndex((l) => FEATURES_HEADER.test(l));
  if (start === -1) return void 0;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (TABLE_HEADER.test(lines[i])) {
      end = i;
      break;
    }
  }
  return { start, end };
}
function rootEnd(lines) {
  const i = lines.findIndex((l) => TABLE_HEADER.test(l));
  return i === -1 ? lines.length : i;
}
var unquote2 = (k) => k.startsWith('"') ? k.slice(1, -1) : k;
function refuseValue(value, snippet) {
  if (/^false\b/.test(value)) throw new Error(`config.toml sets 'hooks = false' explicitly \u2014 not overriding it. Enable hooks manually:
${snippet}`);
  throw new Error(`config.toml has an unrecognized 'hooks =' feature setting \u2014 edit it manually:
${snippet}`);
}
function enableHooksFeature(content) {
  const { lines, eol } = splitLines(content);
  const range = featuresTableRange(lines);
  if (range) {
    const table = lines.slice(range.start + 1, range.end);
    if (table.some((l) => /^\s*hooks\s*=\s*true\b/.test(l))) return { content, changed: false };
    if (table.some((l) => /^\s*hooks\s*=\s*false\b/.test(l))) refuseValue("false", MANUAL_SNIPPET);
    if (table.some((l) => /^\s*hooks\s*=/.test(l))) refuseValue("?", MANUAL_SNIPPET);
    const next = [...lines.slice(0, range.start + 1), OUR_LINE, ...lines.slice(range.start + 1)];
    return { content: next.join(eol), changed: true };
  }
  const root = lines.slice(0, rootEnd(lines));
  const dotted = root.map((l, i) => ({ i, m: ROOT_DOTTED.exec(l) })).filter((d) => d.m);
  if (dotted.length > 0) {
    const hooks = dotted.find((d) => unquote2(d.m[1]) === "hooks");
    if (hooks) {
      if (/^true\b/.test(hooks.m[2])) return { content, changed: false };
      refuseValue(hooks.m[2], "features.hooks = true");
    }
    const last = dotted[dotted.length - 1].i;
    return { content: [...lines.slice(0, last + 1), OUR_DOTTED, ...lines.slice(last + 1)].join(eol), changed: true };
  }
  const inlineAt = root.findIndex((l) => ROOT_INLINE.test(l));
  if (inlineAt !== -1) {
    const [, head, body, comment] = ROOT_INLINE.exec(lines[inlineAt]);
    const hooks = HOOKS_KEY.exec(body);
    if (hooks) {
      if (/^true$/.test(hooks[1])) return { content, changed: false };
      refuseValue(hooks[1], "features = { \u2026, hooks = true }");
    }
    if (comment !== void 0) {
      throw new Error(
        `config.toml declares features as a commented inline table \u2014 add hooks to it manually:
${lines[inlineAt].replace(/\}\s*#.*$/, "")}${body.trim() ? ", " : ""}hooks = true }`
      );
    }
    const items = body.trim();
    lines[inlineAt] = `${head} ${items}${items ? ", " : ""}hooks = true } ${INLINE_MARK}`;
    return { content: lines.join(eol), changed: true };
  }
  const block = [BLOCK_START, "[features]", "hooks = true", BLOCK_END, ""].join(eol);
  const base = content === "" || content.endsWith("\n") ? content : `${content}${eol}`;
  return { content: `${base}${base === "" ? "" : eol}${block}`, changed: true };
}
function hooksFeatureEnabled(content) {
  const { lines } = splitLines(content);
  const range = featuresTableRange(lines);
  if (range && lines.slice(range.start + 1, range.end).some((l) => /^\s*hooks\s*=\s*true\b/.test(l))) return true;
  const root = lines.slice(0, rootEnd(lines));
  if (root.some((l) => /^\s*(?:features|"features")\s*\.\s*(?:hooks|"hooks")\s*=\s*true\b/.test(l))) return true;
  return root.some((l) => {
    const m = ROOT_INLINE.exec(l);
    return m !== null && HOOKS_KEY.exec(m[2])?.[1] === "true";
  });
}
function removeLegacyHookLine(lines) {
  const range = featuresTableRange(lines);
  if (!range) return lines;
  const hookOffset = lines.slice(range.start + 1, range.end).findIndex((line) => /^\s*hooks\s*=\s*true\s*(#.*)?$/.test(line));
  if (hookOffset === -1) return lines;
  const hookIndex = range.start + 1 + hookOffset;
  const withoutHook = [...lines.slice(0, hookIndex), ...lines.slice(hookIndex + 1)];
  const updatedRange = featuresTableRange(withoutHook);
  if (!updatedRange) return withoutHook;
  const tableIsEmpty = withoutHook.slice(updatedRange.start + 1, updatedRange.end).every((line) => line.trim() === "");
  if (!tableIsEmpty) return withoutHook;
  return [...withoutHook.slice(0, updatedRange.start), ...withoutHook.slice(updatedRange.end)];
}
function removeManagedBlocks(lines) {
  const kept = [];
  let changed = false;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i]?.trim() !== BLOCK_START) {
      kept.push(lines[i]);
      continue;
    }
    const end = lines.findIndex((line, index) => index > i && line.trim() === BLOCK_END);
    if (end === -1) {
      kept.push(lines[i]);
      continue;
    }
    kept.push(...removeLegacyHookLine(lines.slice(i + 1, end)));
    changed = true;
    i = end;
  }
  return { lines: changed ? kept : lines, changed };
}
function disableHooksFeature(content) {
  const { lines, eol } = splitLines(content);
  const managed = removeManagedBlocks(lines);
  let changed = managed.changed;
  const kept = [];
  for (const line of managed.lines) {
    if (line.trim() === OUR_LINE || line.trim() === OUR_DOTTED) {
      changed = true;
      continue;
    }
    const m = ROOT_INLINE.exec(line);
    if (m && m[3]?.trim() === INLINE_MARK) {
      const items = m[2].split(",").map((s) => s.trim()).filter((s) => s !== "" && !/^hooks\s*=\s*true$/.test(s));
      kept.push(`${m[1]} ${items.join(", ")}${items.length > 0 ? " " : ""}}`);
      changed = true;
      continue;
    }
    kept.push(line);
  }
  return { content: changed ? kept.join(eol).replace(eol === "\r\n" ? /(?:\r\n){3,}/g : /\n{3,}/g, eol + eol) : content, changed };
}
function hookStateHeader(key) {
  return `[hooks.state.${JSON.stringify(key)}]`;
}
function exactTableRange(lines, header) {
  const start = lines.findIndex((line) => line.trim() === header);
  if (start === -1) return void 0;
  let end = lines.length;
  for (let index = start + 1; index < lines.length; index++) {
    if (TABLE_HEADER.test(lines[index])) {
      end = index;
      break;
    }
  }
  return { start, end };
}
function upsertHookTrust(content, entries) {
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  let out = content;
  let changed = false;
  for (const entry of entries) {
    const header = hookStateHeader(entry.key);
    const trustedLine = `trusted_hash = ${JSON.stringify(entry.trustedHash)}`;
    const lines = out.split(/\r?\n/);
    const range = exactTableRange(lines, header);
    if (!range) {
      const base = out === "" || out.endsWith("\n") ? out : `${out}${eol}`;
      out = `${base}${base === "" ? "" : eol}${header}${eol}${trustedLine}${eol}`;
      changed = true;
      continue;
    }
    const trustedOffset = lines.slice(range.start + 1, range.end).findIndex((line) => /^\s*trusted_hash\s*=/.test(line));
    if (trustedOffset === -1) {
      lines.splice(range.start + 1, 0, trustedLine);
      out = lines.join(eol);
      changed = true;
      continue;
    }
    const trustedIndex = range.start + 1 + trustedOffset;
    if (lines[trustedIndex].trim() !== trustedLine) {
      lines[trustedIndex] = trustedLine;
      out = lines.join(eol);
      changed = true;
    }
  }
  return { content: out, changed };
}
function removeHookTrust(content, keys) {
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  let out = content;
  let changed = false;
  for (const key of keys) {
    const lines = out.split(/\r?\n/);
    const range = exactTableRange(lines, hookStateHeader(key));
    if (!range) continue;
    const body = lines.slice(range.start + 1, range.end);
    const keptBody = body.filter((line) => !/^\s*trusted_hash\s*=/.test(line));
    if (keptBody.length === body.length) continue;
    const hasOtherSettings = keptBody.some((line) => line.trim() !== "" && !/^\s*#/.test(line));
    if (hasOtherSettings) {
      lines.splice(range.start + 1, body.length, ...keptBody);
    } else {
      lines.splice(range.start, range.end - range.start);
    }
    out = lines.join(eol).replace(eol === "\r\n" ? /(?:\r\n){3,}/g : /\n{3,}/g, eol + eol);
    changed = true;
  }
  return { content: out, changed };
}
function staleHookTrustKeys(content, hooksPath, hashes, keep) {
  const lines = content.split(/\r?\n/);
  const stale = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*\[hooks\.state\.("(?:[^"\\]|\\.)*")\]\s*$/.exec(lines[i]);
    if (!m) continue;
    let key;
    try {
      key = JSON.parse(m[1]);
    } catch {
      continue;
    }
    if (!key.startsWith(`${hooksPath}:`) || keep.has(key)) continue;
    for (let j = i + 1; j < lines.length && !TABLE_HEADER.test(lines[j]); j++) {
      const h = /^\s*trusted_hash\s*=\s*("(?:[^"\\]|\\.)*")/.exec(lines[j]);
      if (h && hashes.has(JSON.parse(h[1]))) stale.push(key);
    }
  }
  return stale;
}

// src/install/codex.ts
function codexHome() {
  return process.env.CODEX_HOME ?? join13(homedir6(), ".codex");
}
function withoutOurGroups2(groups) {
  if (!Array.isArray(groups)) return [];
  return groups.map((g) => ({ ...g, hooks: (g.hooks ?? []).filter((h) => !isSecretgateHook(h.command, "codex")) })).filter((g) => g.hooks.length > 0);
}
var EVENTS2 = [
  { event: "UserPromptSubmit", arg: "user-prompt-submit" },
  { event: "PreToolUse", arg: "pre-tool-use", matcher: ".*" },
  { event: "PostToolUse", arg: "post-tool-use", matcher: ".*" }
];
var CODEX_HOOK_COUNT = EVENTS2.length;
var EVENT_KEY = {
  UserPromptSubmit: "user_prompt_submit",
  PreToolUse: "pre_tool_use",
  PostToolUse: "post_tool_use"
};
function hookTrustHash(event, group, handler) {
  if (typeof handler.command !== "string") throw new Error("cannot trust a command hook without a command");
  const normalizedHandler = {
    type: "command",
    command: handler.command,
    timeout: Math.max(handler.timeout ?? 600, 1),
    async: handler.async ?? false,
    ...handler.statusMessage === void 0 ? {} : { statusMessage: handler.statusMessage }
  };
  const identity = {
    event_name: EVENT_KEY[event],
    ...event === "UserPromptSubmit" || group.matcher === void 0 ? {} : { matcher: group.matcher },
    hooks: [normalizedHandler]
  };
  const serialized = JSON.stringify(canonicalize(identity));
  return `sha256:${createHash5("sha256").update(serialized).digest("hex")}`;
}
function ourHookTrustEntries(hooksPath) {
  const root = JSON.parse(readFileSync10(hooksPath, "utf8"));
  const entries = [];
  for (const { event } of EVENTS2) {
    for (const [groupIndex, group] of (root.hooks?.[event] ?? []).entries()) {
      for (const [handlerIndex, handler] of (group.hooks ?? []).entries()) {
        if (typeof handler.command !== "string" || !isSecretgateHook(handler.command, "codex")) continue;
        entries.push({
          key: `${hooksPath}:${EVENT_KEY[event]}:${groupIndex}:${handlerIndex}`,
          trustedHash: hookTrustHash(event, group, handler)
        });
      }
    }
  }
  return entries;
}
function codexWiringStatus(codexDir) {
  try {
    const hooksPath = join13(realpathSync4(codexDir), "hooks.json");
    const config = readFileSync10(join13(codexDir, "config.toml"), "utf8");
    const entries = ourHookTrustEntries(hooksPath);
    const tables = config.split(/(?=^\s*\[)/m);
    const trusted = entries.filter(
      (entry) => tables.some((table) => {
        const lines = table.trim().split(/\r?\n/);
        return lines[0]?.trim() === `[hooks.state.${JSON.stringify(entry.key)}]` && lines.some((line) => line.trim() === `trusted_hash = ${JSON.stringify(entry.trustedHash)}`) && !lines.some((line) => /^\s*enabled\s*=\s*false\b/.test(line));
      })
    ).length;
    return { trusted, expected: entries.length, feature: hooksFeatureEnabled(config) };
  } catch {
    return { trusted: 0, expected: 0, feature: false };
  }
}
function codexTree(codexDir) {
  const within = [homedir6(), dirname11(resolve7(codexDir))];
  assertWithin(join13(codexDir, "hooks.json"), within);
  assertWithin(join13(codexDir, "config.toml"), within);
  return within;
}
function writeTextWithBackup(path, content) {
  if (existsSync7(path)) {
    const stamp = (/* @__PURE__ */ new Date()).toISOString().replaceAll(/[:.]/g, "-");
    copyFileSync3(path, `${path}.secretgate-backup-${stamp}`);
  }
  rewriteFileAtomic(path, content);
}
function withoutStaleTrust(content, hooksPath, ours, keep) {
  const stale = staleHookTrustKeys(content, hooksPath, new Set(ours.map((e) => e.trustedHash)), new Set(keep));
  return removeHookTrust(content, stale);
}
function installCodex({ codexDir, command }) {
  mkdirSync8(codexDir, { recursive: true });
  const within = codexTree(codexDir);
  const hooksPath = join13(realpathSync4(codexDir), "hooks.json");
  const hooksReport = editJsonFile(
    hooksPath,
    (root) => {
      root.hooks ??= {};
      for (const { event, arg, matcher } of EVENTS2) {
        const kept = withoutOurGroups2(root.hooks[event]);
        const group = {
          hooks: [{ type: "command", command: `${command} hook codex ${arg}`, timeout: 30, statusMessage: "secretgate" }]
        };
        if (matcher) group.matcher = matcher;
        root.hooks[event] = [...kept, group];
      }
    },
    { within }
  );
  const configPath2 = join13(codexDir, "config.toml");
  const current = existsSync7(configPath2) ? readFileSync10(configPath2, "utf8") : "";
  const featureEdit = enableHooksFeature(current);
  const legacyPath = resolve7(codexDir, "hooks.json");
  const legacyKeys = legacyPath === hooksPath ? [] : ourHookTrustEntries(hooksPath).map((entry) => entry.key.replace(hooksPath, legacyPath));
  const migrated = removeHookTrust(featureEdit.content, legacyKeys);
  const ours = ourHookTrustEntries(hooksPath);
  const pruned = withoutStaleTrust(
    migrated.content,
    hooksPath,
    ours,
    ours.map((e) => e.key)
  );
  const trustEdit = upsertHookTrust(pruned.content, ours);
  const configChanged = featureEdit.changed || migrated.changed || pruned.changed || trustEdit.changed;
  if (configChanged) writeTextWithBackup(configPath2, trustEdit.content);
  return {
    hooks: hooksReport,
    configChanged,
    guidance: [
      "codex: tool outputs are protected with PostToolUse block-and-replace: when a secret is found, Codex rejects the raw result and gives the model only Secretgate's locally redacted replacement.",
      'codex: for OS-enforced file protection, consider a permissions profile in config.toml, e.g.:\n  [permissions.secretgate.filesystem.":workspace_roots"]\n  "**/*.env" = "deny"\n  (not added automatically \u2014 it does not compose with legacy sandbox_mode settings).'
    ]
  };
}
function uninstallCodex({ codexDir }) {
  const within = codexTree(codexDir);
  const hooksPath = existsSync7(codexDir) ? join13(realpathSync4(codexDir), "hooks.json") : resolve7(codexDir, "hooks.json");
  const ours = existsSync7(hooksPath) ? ourHookTrustEntries(hooksPath) : [];
  const trustKeys = ours.map((entry) => entry.key);
  let hooksReport = { path: hooksPath, changed: false };
  if (existsSync7(hooksPath)) {
    hooksReport = editJsonFile(
      hooksPath,
      (root) => {
        if (root.hooks && typeof root.hooks === "object") {
          for (const { event } of EVENTS2) {
            const kept = withoutOurGroups2(root.hooks[event]);
            if (kept.length > 0) root.hooks[event] = kept;
            else delete root.hooks[event];
          }
          if (Object.keys(root.hooks).length === 0) delete root.hooks;
        }
      },
      { within }
    );
  }
  const configPath2 = join13(codexDir, "config.toml");
  let configChanged = false;
  if (existsSync7(configPath2)) {
    const current = readFileSync10(configPath2, "utf8");
    const removed = removeHookTrust(current, trustKeys);
    const stale = withoutStaleTrust(removed.content, hooksPath, ours, []);
    const trustEdit = { content: stale.content, changed: removed.changed || stale.changed };
    const remaining = existsSync7(hooksPath) ? JSON.parse(readFileSync10(hooksPath, "utf8")).hooks : void 0;
    const foreignHooks = remaining && Object.keys(remaining).length > 0;
    const sharedConfig = /\[hooks\.(?!state\b)|\[plugins\./.test(trustEdit.content);
    const featureEdit = foreignHooks || sharedConfig ? { content: trustEdit.content, changed: false } : disableHooksFeature(trustEdit.content);
    if (trustEdit.changed || featureEdit.changed) {
      writeTextWithBackup(configPath2, featureEdit.content);
      configChanged = true;
    }
  }
  return { hooks: hooksReport, configChanged };
}

// src/cli.ts
init_paths();

// src/install/opencode.ts
init_main();
init_fs_atomic();
import { copyFileSync as copyFileSync4, existsSync as existsSync8, mkdirSync as mkdirSync9, readFileSync as readFileSync11, rmSync as rmSync7 } from "fs";
import { homedir as homedir7 } from "os";
import { dirname as dirname12, join as join14 } from "path";
var OWNERSHIP_MARKER = "SecretgatePlugin";
function opencodeConfigDir() {
  const custom = process.env.OPENCODE_CONFIG_DIR;
  if (custom && custom !== "") return custom;
  const xdg = process.env.XDG_CONFIG_HOME;
  return join14(xdg && xdg !== "" ? xdg : join14(homedir7(), ".config"), "opencode");
}
function opencodePluginFile(configDir) {
  return join14(configDir, "plugins", "secretgate.js");
}
function removeStalePlugin(configDir) {
  const stale = join14(configDir, "plugin", "secretgate.js");
  if (!existsSync8(stale) || !readFileSync11(stale, "utf8").includes(OWNERSHIP_MARKER)) return false;
  rmSync7(stale);
  return true;
}
function installOpencode(options) {
  const { configDir } = options;
  const target = opencodePluginFile(configDir);
  const content = "pluginContent" in options ? options.pluginContent : readFileSync11(options.pluginSource, "utf8");
  if (existsSync8(target)) {
    const existing = readFileSync11(target, "utf8");
    if (!existing.includes(OWNERSHIP_MARKER)) {
      throw new Error(`refusing to overwrite ${target}: the existing file is not ours (foreign plugin?). Remove it manually first.`);
    }
    if (existing === content) return { path: target, changed: removeStalePlugin(configDir) };
  }
  mkdirSync9(dirname12(target), { recursive: true });
  writeFileAtomic(target, content, 420);
  removeStalePlugin(configDir);
  return { path: target, changed: true };
}
function withoutNpmPin(path) {
  const text = readFileSync11(path, "utf8");
  if (text.trim() === "") return void 0;
  const errors = [];
  const cfg = parse2(text, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length > 0) throw new SettingsParseError(path, printParseErrorCode(errors[0].error));
  if (cfg === null || typeof cfg !== "object" || Array.isArray(cfg)) throw new SettingsParseError(path, "top level is not an object");
  const plugin = cfg.plugin;
  if (!Array.isArray(plugin)) return void 0;
  const kept = plugin.filter((p) => !(typeof p === "string" && /^secretgate@/.test(p)));
  if (kept.length === plugin.length) return void 0;
  const fmt = { formattingOptions: { insertSpaces: true, tabSize: 2, eol: text.includes("\r\n") ? "\r\n" : "\n" } };
  return applyEdits(text, modify(text, ["plugin"], kept.length > 0 ? kept : void 0, fmt));
}
function uninstallOpencode({ configDir }) {
  const target = opencodePluginFile(configDir);
  const edits = [];
  for (const name of ["opencode.json", "opencode.jsonc"]) {
    const path = join14(configDir, name);
    if (!existsSync8(path)) continue;
    assertWithin(path, [homedir7(), dirname12(configDir)]);
    const text = withoutNpmPin(path);
    if (text !== void 0) edits.push({ path, text });
  }
  let changed = false;
  if (existsSync8(target) && readFileSync11(target, "utf8").includes(OWNERSHIP_MARKER)) {
    rmSync7(target);
    changed = true;
  }
  if (removeStalePlugin(configDir)) changed = true;
  for (const { path, text } of edits) {
    copyFileSync4(path, `${path}.secretgate-backup-${(/* @__PURE__ */ new Date()).toISOString().replaceAll(/[:.]/g, "-")}`);
    rewriteFileAtomic(path, text);
    changed = true;
  }
  return { path: target, changed };
}

// src/secret-prompt.ts
function readHiddenLine(prompt, input, write) {
  if (!input.isTTY || typeof input.setRawMode !== "function") return Promise.resolve(void 0);
  const setRawMode = input.setRawMode.bind(input);
  return new Promise((resolve9) => {
    let value = "";
    const finish = (result) => {
      input.off("data", onData);
      setRawMode(false);
      input.pause();
      write("\n");
      resolve9(result);
    };
    const onData = (chunk) => {
      for (const ch of String(chunk)) {
        if (ch === "\r" || ch === "\n") return finish(value);
        if (ch === "") return finish(void 0);
        if (ch === "\x1B") break;
        if (ch === "") {
          if (value === "") return finish(void 0);
          continue;
        }
        if (ch === "\x7F" || ch === "\b") {
          value = [...value].slice(0, -1).join("");
          continue;
        }
        if (ch < " ") continue;
        value += ch;
      }
    };
    write(prompt);
    input.setEncoding?.("utf8");
    setRawMode(true);
    input.on("data", onData);
    input.resume();
  });
}

// src/cli.ts
init_self();
init_placeholder();
init_vault();

// src/version.ts
var VERSION = "1.10.0";

// src/cli.ts
var USAGE2 = `secretgate ${VERSION} \u2014 local secrets firewall for coding agents

Usage: secretgate <command> [options]

Commands:
  init        One-shot: install for the agents on this machine and verify the firewall fires
  install     Wire secretgate into an agent (--claude-code | --codex | --opencode | --all)
  uninstall   Remove exactly what install added
  status      Doctor: what is wired, versions, vault health, known limitations
  scan        Scan a file, directory or stdin (-) for secrets; exit 1 on findings (--no-gitleaks: JS engine only)
  pipe        Read stdin, write it back with secrets redacted to placeholders
  allow       Allowlist a value (hashed; bare \`allow\` prompts for it hidden, \`allow -\` reads stdin, \`allow --placeholder SECRETGATE_\u2026\` takes it from the vault), a rule id (--rule) or a path glob (--path)
  trust       Let the hooks honor this repo's .secretgate.json allowlist (--revoke to undo)
  scope       Show the project scope; \`scope check <path\u2026>\` exits 1 if a path is outside it
  vault       Manage the placeholder vault (list | clear) \u2014 never prints secrets
  verifier    The experimental, opt-in ML verifier (status | fetch | on [--threshold f1|f05|f2] | off)
  disable     Turn the firewall off for this run (--minutes N | --forever | --session, --project, --session <id>; --scope also lifts the project scope)
  enable      Turn it back on (--project, --session [id], --all)
  hook        Internal: agent hook entrypoint (secretgate hook <agent> <event>)

Options:
  --version   Print the version
  --help      Print this help

Disabling: \`secretgate disable\` pauses the current agent run for ${DEFAULT_DISABLE_MINUTES} minutes and
expires on its own. \`secretgate disable --session\` pauses it for the session's
LIFETIME instead \u2014 off until this run ends, then a new session is protected with
no timer to wait on. \`SECRETGATE_DISABLE=1 <agent>\` disables one process without
touching any state. None stop placeholder restore or the project scope, and
\`scan\`/\`pipe\` always run.

Scope: a "scope" in .secretgate.json keeps the agent inside some directories of
the project (reads, edits, searches, shell commands, @mentions). The nearest
.secretgate.json from the working directory up to the repository root is used.
`;
async function readIoStdinCapped(io, cap) {
  if (io.stdin) {
    const text = await io.stdin();
    return { text, truncated: text.length > cap };
  }
  let data = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    data += chunk;
    if (data.length > cap) return { text: data.slice(0, cap), truncated: true };
  }
  return { text: data, truncated: false };
}
async function readIoStdin(io) {
  if (io.stdin) return io.stdin();
  let data = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) data += chunk;
  return data;
}
var SKIP_DIRS = /* @__PURE__ */ new Set([
  ".git",
  "node_modules",
  ".pnpm",
  "dist",
  "coverage",
  ".venv",
  "__pycache__",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".turbo",
  ".output",
  ".parcel-cache",
  ".astro",
  ".vercel"
]);
var MAX_FILE_BYTES = 2 * 1024 * 1024;
function* walkFiles(root) {
  for (const entry of readdirSync4(root, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const full = join17(root, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walkFiles(full);
    } else if (entry.isFile()) {
      yield full;
    }
  }
}
function readTextFile(path) {
  const stats = statSync6(path);
  if (stats.size === 0) return { skipped: "empty" };
  if (stats.size > MAX_FILE_BYTES) return { skipped: "too-large" };
  const buf = readFileSync14(path);
  const probe = buf.subarray(0, 8192);
  if (probe.includes(0)) return { skipped: "binary" };
  return { text: buf.toString("utf8") };
}
function hashPrefix(secret) {
  return sha256(secret).slice(0, 12);
}
async function gitleaksExtra(bin, text, found, allowlist) {
  const known = new Set(found.map((f) => f.secret));
  const encodedLines = new Set(found.filter((f) => f.encoding !== void 0).map((f) => f.line));
  const extra = [];
  let lineStarts3;
  for (const g of await scanWithGitleaks(text, { bin })) {
    if (!g.secret || known.has(g.secret) || isNonSecret(g.secret) || isAllowedValue(g.secret, allowlist) || isDisabledRule(g.ruleId, allowlist)) continue;
    if (g.startLine !== void 0 && encodedLines.has(g.startLine - 1) && !text.includes(g.secret)) continue;
    lineStarts3 ??= [0, ...[...text.matchAll(/\n/g)].map((m) => m.index + 1)];
    const reported = g.startLine !== void 0 && g.startLine <= lineStarts3.length ? text.indexOf(g.secret, lineStarts3[g.startLine - 1]) : -1;
    const start = reported !== -1 ? reported : Math.max(0, text.indexOf(g.secret));
    if (isNonSecretInContext(text, start, g.secret, g.ruleId)) continue;
    known.add(g.secret);
    const line = g.startLine !== void 0 && reported !== -1 ? g.startLine - 1 : text.slice(0, start).split("\n").length - 1;
    extra.push({
      ruleId: `gitleaks:${g.ruleId}`,
      match: g.secret,
      secret: g.secret,
      start,
      end: start + g.secret.length,
      entropy: shannonEntropy(g.secret),
      line
    });
  }
  return extra;
}
async function cmdScan(args, io) {
  let json = false;
  let hybrid = true;
  const excludes = [];
  let target;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--json") json = true;
    else if (a === "--no-gitleaks") hybrid = false;
    else if (a === "--exclude") {
      const g = args[++i];
      if (!g) {
        io.stderr("scan: --exclude requires a glob\n");
        return 2;
      }
      excludes.push(g);
    } else if (!target) target = a;
    else {
      io.stderr(`scan: unexpected argument ${a}
`);
      return 2;
    }
  }
  if (!target) {
    io.stderr("scan: expected a file, a directory or '-' for stdin\n");
    return 2;
  }
  const cfg = loadConfig(process.cwd());
  const allowlist = cfg.scanAllowlist;
  const gitleaks = hybrid && cfg.hybrid === "auto" ? gitleaksPath() : null;
  const groups = [];
  const extra = [];
  const tooLarge = [];
  let gitleaksError;
  const scanText = (text, sourcePath, label) => {
    const found = scan(text, { sourcePath, allowlist });
    const group = groups.push(found.map((finding2) => ({ finding: finding2, path: label }))) - 1;
    if (gitleaks)
      extra.push({
        group,
        run: async () => {
          try {
            return (await gitleaksExtra(gitleaks, text, found, allowlist)).map((finding2) => ({ finding: finding2, path: label }));
          } catch (err) {
            gitleaksError ??= err instanceof Error ? err.message.split("\n")[0] : String(err);
            return [];
          }
        }
      });
  };
  if (target === "-") {
    scanText(await readIoStdin(io), void 0, "stdin");
  } else {
    const root = resolve8(target);
    const stats = statSync6(root, { throwIfNoEntry: false });
    if (!stats) {
      io.stderr(`scan: no such file or directory: ${target}
`);
      return 2;
    }
    const files = stats.isDirectory() ? [...walkFiles(root)] : [root];
    for (const file of files) {
      const rel = stats.isDirectory() ? relative5(root, file) : file;
      const fromCwd = relative5(process.cwd(), file);
      if (excludes.some((g) => pathMatchesGlob(rel, g) || pathMatchesGlob(fromCwd, g))) continue;
      if (allowlist.paths?.some((g) => pathMatchesGlob(rel, g) || pathMatchesGlob(fromCwd, g))) continue;
      const nameRule = sensitiveFileNameRule(rel);
      if (nameRule) {
        groups.push([{ finding: { ruleId: nameRule, match: rel, secret: "", start: 0, end: 0, entropy: 0, line: 0 }, path: rel }]);
        continue;
      }
      const read = readTextFile(file);
      if ("skipped" in read) {
        if (read.skipped === "too-large") tooLarge.push(rel);
        continue;
      }
      scanText(read.text, fromCwd.startsWith("..") ? rel : fromCwd, rel);
    }
  }
  let next = 0;
  const worker = async () => {
    while (next < extra.length) {
      const { group, run: run2 } = extra[next++];
      const added = await run2();
      if (added.length > 0) groups[group] = [...groups[group], ...added].sort((a, b) => a.finding.line - b.finding.line || a.finding.start - b.finding.start);
    }
  };
  await Promise.all(Array.from({ length: Math.min(8, extra.length) }, worker));
  const hits = groups.flat();
  if (gitleaksError) io.stderr(`secretgate: gitleaks failed (${gitleaksError}) \u2014 these results come from the JS engine only
`);
  if (tooLarge.length > 0)
    io.stderr(
      `secretgate: ${tooLarge.length} file(s) over ${MAX_FILE_BYTES / 1024 / 1024} MB NOT scanned: ${tooLarge.slice(0, 5).join(", ")}${tooLarge.length > 5 ? ", \u2026" : ""} \u2014 scan each with \`secretgate scan - < FILE\` (stdin has no size limit) or exclude them explicitly
`
    );
  if (json) {
    io.stdout(
      `${JSON.stringify(
        {
          version: VERSION,
          findings: hits.map(({ finding: finding2, path }) => ({
            ruleId: finding2.ruleId,
            path,
            line: finding2.line + 1,
            entropy: Number(finding2.entropy.toFixed(3)),
            length: finding2.secret.length,
            sha256: hashPrefix(finding2.secret),
            ...finding2.encoding !== void 0 ? { encoding: finding2.encoding } : {}
          }))
        },
        null,
        2
      )}
`
    );
  } else if (hits.length === 0) {
    io.stdout("secretgate: no secrets found\n");
  } else {
    for (const { finding: finding2, path } of hits) {
      const detail = finding2.secret === "" ? "[sensitive file name]" : `[len ${finding2.secret.length}, entropy ${finding2.entropy.toFixed(2)}, sha256 ${hashPrefix(finding2.secret)}]`;
      io.stdout(`${path}:${finding2.line + 1}  ${finding2.ruleId}  ${detail}
`);
    }
    io.stdout(`secretgate: ${hits.length} finding(s). Allow a value with \`secretgate allow\` (prompts for it, hidden) or \`secretgate allow -\` (stdin).
`);
  }
  return hits.length > 0 ? 1 : 0;
}
async function cmdPipe(_args, io) {
  const text = await readIoStdin(io);
  const cfg = loadConfig(process.cwd());
  const vault = new Vault();
  let r;
  try {
    r = redactText(text, vault, "pipe", { allowlist: cfg.allowlist });
  } catch {
    io.stderr("pipe: this input could not be redacted safely \u2014 nothing was written\n");
    return 2;
  }
  io.stdout(r.text);
  return 0;
}
async function cmdAllow(args, io) {
  try {
    if (args[0] === "--rule" && args[1]) {
      writeAllow({ rules: [args[1]] });
      io.stdout(`secretgate: rule '${args[1]}' allowlisted
`);
      return 0;
    }
    if (args[0] === "--path" && args[1]) {
      writeAllow({ paths: [args[1]] });
      io.stdout(`secretgate: path glob '${args[1]}' allowlisted
`);
      return 0;
    }
    if (args[0] === "--placeholder") return allowPlaceholder(args[1], io);
    const value = args[0] === "-" ? (await readIoStdin(io)).replace(/\r?\n$/, "") : args.length === 0 ? await (io.readHidden ?? ((prompt) => readHiddenLine(prompt, process.stdin, (s) => process.stderr.write(s))))(
      "Value to allowlist (input hidden, Enter to confirm): "
    ) : args[0];
    if (!value || value.startsWith("--")) {
      io.stderr(
        `allow: expected <value>, - (the value on stdin), --placeholder <${PLACEHOLDER_PREFIX}\u2026>, --rule <id> or --path <glob>${args.length === 0 ? "; run a bare `allow` in a terminal to type the value hidden" : ""}
`
      );
      return 2;
    }
    writeAllow({ sha256: [sha256(value)] });
    io.stdout(`secretgate: value allowlisted (stored as sha256 ${sha256(value).slice(0, 12)}\u2026, never in clear)
`);
    return 0;
  } catch (err) {
    if (!(err instanceof AllowlistFileError)) throw err;
    io.stderr(`allow: ${err.message}
`);
    return 2;
  }
}
function allowPlaceholder(placeholder, io) {
  if (!placeholder || !new RegExp(`^${PLACEHOLDER_PREFIX}[0-9a-f]{12,16}$`).test(placeholder)) {
    io.stderr(`allow --placeholder: expected a placeholder such as ${PLACEHOLDER_PREFIX}0123456789ab
`);
    return 2;
  }
  const value = new Vault().secretFor(placeholder);
  if (value === void 0) {
    io.stderr(
      `allow --placeholder: ${placeholder} is not in the vault (${defaultVaultHome()}) \u2014 it was cleared, or the placeholder comes from another machine
`
    );
    return 2;
  }
  writeAllow({ sha256: [sha256(value)] });
  io.stdout(`secretgate: the value behind ${placeholder} is allowlisted (stored as sha256 ${sha256(value).slice(0, 12)}\u2026, never in clear)
`);
  return 0;
}
async function cmdTrust(args, io) {
  const revoke = args.includes("--revoke");
  const unknown = args.find((a) => a !== "--revoke");
  if (unknown) {
    io.stderr(`trust: unknown option ${unknown}
`);
    return 2;
  }
  const files = projectConfigFiles(process.cwd());
  if (files.length === 0) {
    io.stderr("trust: no .secretgate.json found from here up to the repository root\n");
    return 2;
  }
  setTrust(files, revoke);
  for (const f of files) io.stdout(`secretgate: ${revoke ? "no longer trusting" : "trusting the current content of"} ${f}
`);
  if (!revoke) io.stdout("secretgate: its allowlist now applies to the hooks. Any edit to the file needs `secretgate trust` again.\n");
  return 0;
}
async function cmdScope(args, io) {
  const cwd = process.cwd();
  const cfg = loadConfig(cwd);
  if (cfg.error) {
    io.stderr(`secretgate: ${cfg.error.file} is invalid: ${cfg.error.message}
`);
    return 2;
  }
  if (args[0] === "check") {
    const paths = args.slice(1);
    if (paths.length === 0) {
      io.stderr("scope check: expected one or more paths\n");
      return 2;
    }
    let out = 0;
    for (const p of paths) {
      const why = cfg.scopes.map((s) => pathOutOfScope(s, p, cwd)).find(Boolean);
      io.stdout(why ? `out  ${p} \u2014 ${why}
` : `in   ${p}
`);
      if (why) out++;
    }
    return out > 0 ? 1 : 0;
  }
  if (args.length > 0) {
    io.stderr(`scope: unknown argument ${args[0]} (try \`secretgate scope check <path\u2026>\`)
`);
    return 2;
  }
  if (cfg.scopes.length === 0) {
    io.stdout("secretgate: no scope \u2014 the agent may read any file here (sensitive files excepted).\n");
    io.stdout('Declare one in .secretgate.json: { "scope": { "allow": ["src/**"], "deny": [], "bash": "paths" } }\n');
    return 0;
  }
  for (const s of cfg.scopes) {
    io.stdout(`scope from ${s.file}
`);
    for (const line of describeScope(s)) io.stdout(`  ${line}
`);
  }
  if (cfg.scopes.length > 1) io.stdout("Every scope above applies: a path must be inside all of them.\n");
  return 0;
}
async function cmdVault(args, io) {
  const vault = new Vault();
  if (args[0] === "list") {
    const entries = vault.list();
    if (entries.length === 0) {
      io.stdout("secretgate: vault is empty\n");
      return 0;
    }
    for (const e of entries) {
      io.stdout(`${e.placeholder}  ${e.ruleId}  first seen ${e.firstSeen}  sources: ${e.sources.join(", ")}
`);
    }
    return 0;
  }
  if (args[0] === "clear") {
    vault.clear();
    io.stdout("secretgate: vault cleared\n");
    return 0;
  }
  io.stderr("vault: expected 'list' or 'clear'\n");
  return 2;
}
function parseDisableFlags(args, io, verb) {
  const flags = { project: false, sessionCurrent: false, minutes: DEFAULT_DISABLE_MINUTES, minutesExplicit: false, all: false, liftScope: false };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--project") flags.project = true;
    else if (a === "--all") flags.all = true;
    else if (a === "--scope" && verb === "disable") flags.liftScope = true;
    else if (a === "--forever") {
      flags.minutes = null;
      flags.minutesExplicit = true;
    } else if (a === "--session") {
      const id = args[i + 1];
      if (!id || id.startsWith("--")) flags.sessionCurrent = true;
      else {
        flags.session = id;
        i++;
      }
    } else if (a === "--minutes") {
      const raw = args[++i];
      const n = Number(raw);
      if (!raw || !Number.isFinite(n) || n <= 0) {
        io.stderr(`${verb}: --minutes expects a positive number
`);
        return void 0;
      }
      flags.minutes = Math.min(Math.floor(n), MAX_DISABLE_MINUTES);
      flags.minutesExplicit = true;
    } else {
      io.stderr(`unknown option: ${a}
`);
      return void 0;
    }
  }
  if (flags.project && (flags.session || flags.sessionCurrent)) {
    io.stderr(`${verb}: --project and --session are different scopes; pass only one
`);
    return void 0;
  }
  return flags;
}
async function cmdDisable(args, io) {
  const flags = parseDisableFlags(args, io, "disable");
  if (!flags) return 2;
  if (flags.all) {
    io.stderr("disable: --all only applies to `secretgate enable`\n");
    return 2;
  }
  const cwd = process.cwd();
  let scope;
  let target;
  let lifetime = false;
  if (flags.sessionCurrent) {
    const session = currentSession(cwd);
    if (!session) {
      io.stderr("disable: no agent run has been seen in this directory yet \u2014 run this from inside your agent (once a prompt has fired), or use --project.\n");
      return 2;
    }
    scope = "session";
    target = session;
    lifetime = !flags.minutesExplicit;
  } else if (flags.project) {
    scope = "path";
    target = cwd;
  } else {
    const session = flags.session ?? currentSession(cwd);
    scope = session ? "session" : "path";
    target = session ?? cwd;
  }
  const until = addPause({ scope, target, minutes: flags.minutes, cwd, lifetime, liftScope: flags.liftScope });
  const what = scope === "session" ? `session ${target}` : `directory ${target}`;
  const bound = until ? `until ${until}` : lifetime ? "until this session ends" : "until you re-enable it";
  io.stdout(`secretgate: DISABLED for ${what} ${bound}
`);
  io.stdout("secretgate: prompts, tool input and tool output are no longer scanned. Placeholder restore still runs, and `scan`/`pipe` still work.\n");
  if (flags.liftScope) io.stdout("secretgate: the project scope (.secretgate.json) is lifted too for this pause.\n");
  else if (loadConfig(cwd).scopes.length > 0) io.stdout("secretgate: the project scope stays enforced \u2014 add --scope to lift it too.\n");
  io.stdout(`secretgate: re-enable with \`secretgate enable${scope === "path" ? " --project" : flags.session ? ` --session ${target}` : " --session"}\`
`);
  if (lifetime) io.stdout("secretgate: this pause covers ONLY this run \u2014 a new session (a new conversation) is protected automatically.\n");
  else if (scope === "session" && !flags.session)
    io.stdout("secretgate: this pause covers that one agent run \u2014 restarting the agent starts a new, protected session.\n");
  return 0;
}
async function cmdEnable(args, io) {
  const flags = parseDisableFlags(args, io, "enable");
  if (!flags) return 2;
  if (flags.all) {
    const cleared = clearPauses();
    io.stdout(`secretgate: re-enabled everywhere (${cleared} pause(s) cleared)
`);
    return 0;
  }
  const cwd = process.cwd();
  const targets = [];
  if (flags.project) {
    targets.push(["path", cwd]);
  } else if (flags.session) {
    targets.push(["session", flags.session]);
  } else if (flags.sessionCurrent) {
    const session = currentSession(cwd);
    if (session) targets.push(["session", session]);
  } else {
    const session = currentSession(cwd);
    if (session) targets.push(["session", session]);
    targets.push(["path", cwd]);
  }
  const removed = targets.flatMap(([scope, target]) => removePause(scope, target).map((cleared) => [scope, cleared]));
  for (const [scope, cleared] of removed) io.stdout(`secretgate: re-enabled for ${scope === "session" ? `session ${cleared}` : `directory ${cleared}`}
`);
  if (removed.length === 0) {
    io.stdout("secretgate: nothing was disabled here \u2014 already protected\n");
    for (const p of activePauses()) io.stdout(`secretgate: note \u2014 ${p.scope} ${p.target} is still paused (\`secretgate enable --all\` clears everything)
`);
  }
  if (envDisabled())
    io.stderr("secretgate: WARNING \u2014 SECRETGATE_DISABLE is set in this environment; unset it (and restart the agent) or secretgate stays off.\n");
  return 0;
}
var HARD_READ_CAP = 64 * 1024 * 1024;
async function cmdHook(args, io) {
  const [agent, event] = args;
  if (!agent || !event) {
    io.stderr("hook: usage: secretgate hook <agent> <event>\n");
    return 2;
  }
  let raw;
  try {
    const read = await readIoStdinCapped(io, HARD_READ_CAP);
    if (read.truncated) {
      const envelope = { __secretgate_unscannable: true };
      const prefix = read.text.slice(0, Math.max(0, read.text.indexOf('"tool_response"')));
      for (const key of ["tool_name", "session_id", "cwd"]) {
        const match = new RegExp(`"${key}"\\s*:\\s*("(?:[^"\\\\]|\\\\.)*")`).exec(prefix);
        if (match) envelope[key] = JSON.parse(match[1]);
      }
      raw = JSON.stringify(envelope);
    } else raw = read.text;
  } catch {
    raw = "__SECRETGATE_STDIN_ERROR__";
  }
  if (agent === "claude-code" || agent === "codex") {
    let r;
    try {
      r = agent === "codex" ? await handleCodex(event, raw) : await handleClaudeCode(event, raw);
    } catch {
      r = failClosed(event, void 0, agent === "codex");
      if (agent === "codex" && event === "post-tool-use")
        r = { stdout: JSON.stringify({ decision: "block", reason: "[secretgate withheld this tool output: it could not be scanned safely]" }), exit: 0 };
    }
    if (r.stdout) io.stdout(r.stdout);
    return r.exit;
  }
  io.stderr(`hook: unknown agent '${agent}'
`);
  return 2;
}
function installedCliCommand() {
  return commandLine(pinSelf());
}
var embeddedOpencodePlugin;
function parseAgentFlags(args, io) {
  const flags = { claudeCode: false, codex: false, opencode: false, project: false };
  for (const a of args) {
    if (a === "--claude-code") flags.claudeCode = true;
    else if (a === "--codex") flags.codex = true;
    else if (a === "--opencode") flags.opencode = true;
    else if (a === "--all") flags.claudeCode = flags.codex = flags.opencode = true;
    else if (a === "--project") flags.project = true;
    else {
      io.stderr(`unknown option: ${a}
`);
      return void 0;
    }
  }
  if (!flags.claudeCode && !flags.codex && !flags.opencode) {
    io.stderr("expected at least one agent: --claude-code | --codex | --opencode | --all\n");
    return void 0;
  }
  return flags;
}
function opencodePlugin() {
  if (embeddedOpencodePlugin !== void 0) return { pluginContent: embeddedOpencodePlugin };
  const selfDir = dirname13(fileURLToPath2(import.meta.url));
  const candidates = [join17(selfDir, "secretgate-opencode.mjs"), join17(selfDir, "..", "scripts", "secretgate-opencode.mjs")];
  const found = candidates.find((c) => existsSync9(c));
  if (!found) throw new Error("cannot locate secretgate-opencode.mjs next to the CLI bundle \u2014 reinstall the package");
  return { pluginSource: found };
}
function claudeSettingsPath(project) {
  return project ? join17(process.cwd(), ".claude", "settings.json") : join17(homedir8(), ".claude", "settings.json");
}
function projectSettingsAliasesGlobal() {
  const canon = (p) => {
    try {
      return realpathSync5(p);
    } catch {
      return resolve8(p);
    }
  };
  return canon(process.cwd()) === canon(homedir8());
}
function trustedClaude() {
  const names = process.platform === "win32" ? ["claude.exe"] : ["claude"];
  const project = repositoryRoot(process.cwd()) ?? process.cwd();
  const inProject = (dir) => !covers(project, homedir8()) && covers(project, dir);
  for (const dir of (process.env.PATH ?? "").split(delimiter3)) {
    if (!isAbsolute6(dir) || /[\\/]node_modules[\\/]\.bin[\\/]?$/.test(dir) || inProject(dir)) continue;
    for (const name of names) {
      const file = join17(dir, name);
      if (statSync6(file, { throwIfNoEntry: false })?.isFile()) return file;
    }
  }
  return void 0;
}
function claudeCodeVersion() {
  const named = process.env.SECRETGATE_CLAUDE_CODE_VERSION?.trim();
  if (named) return named;
  const claude = trustedClaude();
  if (claude === void 0) return void 0;
  try {
    return execFileSync(claude, ["--version"], { encoding: "utf8", timeout: 5e3, stdio: ["ignore", "pipe", "ignore"] }).trim() || void 0;
  } catch {
    return void 0;
  }
}
function batchHookAbsence(version) {
  const known = claudeCodeVersionOf(version);
  return known ? `Claude Code ${known.join(".")} ignores a whole settings file that names a hook event it does not know (fixed in ${BATCH_HOOK_MIN_VERSION}): upgrade Claude Code, then re-run \`secretgate init\`` : `Claude Code's version could not be found (\`claude --version\`), and before ${BATCH_HOOK_MIN_VERSION} it ignores a whole settings file that names a hook event it does not know: re-run \`secretgate init\` where \`claude\` runs, or set SECRETGATE_CLAUDE_CODE_VERSION`;
}
function installForAgents(flags, io) {
  const outcome = { installed: { claudeCode: false, codex: false, opencode: false }, errors: [] };
  const attempt = (name, fn) => {
    try {
      fn();
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message.split("\n")[0] : String(err);
      io.stderr(`${name}: could not install \u2014 ${msg}
`);
      outcome.errors.push(`${name}: ${msg}`);
      return false;
    }
  };
  if (flags.claudeCode) {
    outcome.installed.claudeCode = attempt("claude-code", () => {
      const settingsPath = claudeSettingsPath(flags.project);
      if (flags.project && projectSettingsAliasesGlobal()) {
        io.stdout("claude-code: note \u2014 the current directory is your home directory, so --project resolves to the GLOBAL settings file.\n");
      }
      mkdirSync12(dirname13(settingsPath), { recursive: true });
      const claudeVersion = claudeCodeVersion();
      const r = installClaudeCode({ settingsPath, command: installedCliCommand(), claudeVersion });
      io.stdout(`claude-code: ${r.changed ? "wired" : "already up to date"} (${r.path})
`);
      if (!claudeCodeTakesBatchHook(claudeVersion))
        io.stdout(`claude-code: failed-call check NOT installed \u2014 the output of a failed tool call is not checked. ${batchHookAbsence(claudeVersion)}.
`);
      if (r.backupPath) io.stdout(`claude-code: previous settings backed up to ${r.backupPath}
`);
      io.stdout("claude-code: restart your Claude Code session so the hooks load.\n");
      io.stdout("claude-code: note \u2014 @file mentions bypass tool hooks; permissions.deny rules cover the common sensitive files.\n");
    });
  }
  if (flags.opencode) {
    outcome.installed.opencode = attempt("opencode", () => {
      const r = installOpencode({ configDir: opencodeConfigDir(), ...opencodePlugin() });
      io.stdout(`opencode: ${r.changed ? "wired" : "already up to date"} (${r.path})
`);
      io.stdout("opencode: restart OpenCode so the plugin loads.\n");
    });
  }
  if (flags.codex) {
    outcome.installed.codex = attempt("codex", () => {
      const dir = codexHome();
      mkdirSync12(dir, { recursive: true });
      const r = installCodex({ codexDir: dir, command: installedCliCommand() });
      io.stdout(`codex: ${r.hooks.changed || r.configChanged ? "wired" : "already up to date"} (${dir})
`);
      for (const g of r.guidance) io.stdout(`${g}
`);
      io.stdout("codex: restart your Codex session so the hooks load (review them with /hooks).\n");
    });
  }
  return outcome;
}
async function cmdInstall(args, io) {
  const flags = parseAgentFlags(args, io);
  if (!flags) return 2;
  const outcome = installForAgents(flags, io);
  const requested = [flags.claudeCode, flags.codex, flags.opencode].filter(Boolean).length;
  const done = Object.values(outcome.installed).filter(Boolean).length;
  if (done === 0) return 2;
  return done < requested ? 1 : 0;
}
function detectAgents() {
  return {
    claudeCode: existsSync9(join17(homedir8(), ".claude")),
    codex: existsSync9(codexHome()),
    opencode: existsSync9(opencodeConfigDir()),
    project: false
  };
}
function spawnHook(agent, event, payload, env) {
  const self = selfInvocation();
  return execFileSync(self.file, [...self.args, "hook", agent, event], { input: JSON.stringify(payload), env, encoding: "utf8" });
}
function verifyClaudeCodeWiring(io, batchWired) {
  const fake = "ghp_" + ["aB3dE6", "gH9jK2", "mN5pQ8", "sT1vW4", "yZ7bC0", "dF6hJ9"].join("");
  const tmpHome = mkdtempSync2(join17(tmpdir3(), "secretgate-verify-"));
  const env = { ...process.env, SECRETGATE_HOME: tmpHome };
  delete env.SECRETGATE_DISABLE;
  const runHook = (event, payload) => {
    const out = spawnHook("claude-code", event, payload, env);
    return out.trim() ? JSON.parse(out) : {};
  };
  let ok = true;
  try {
    const block = runHook("user-prompt-submit", { hook_event_name: "UserPromptSubmit", cwd: tmpHome, prompt: `deploy with ${fake}` });
    if (block.decision === "block" && !JSON.stringify(block).includes(fake)) {
      io.stdout("  \u2713 a secret pasted in a prompt is blocked (and the raw value is not echoed)\n");
    } else {
      io.stdout("  \u2717 prompt block FAILED \u2014 a pasted secret would reach the model\n");
      ok = false;
    }
    const post = runHook("post-tool-use", {
      hook_event_name: "PostToolUse",
      cwd: tmpHome,
      tool_name: "Bash",
      tool_input: { command: "env" },
      tool_response: `PATH=/bin
TOKEN=${fake}
`
    });
    const redacted = post?.hookSpecificOutput?.updatedToolOutput ?? "";
    if (typeof redacted === "string" && redacted.includes("SECRETGATE_") && !redacted.includes(fake)) {
      io.stdout("  \u2713 a secret in tool output is redacted before the model sees it\n");
    } else {
      io.stdout("  \u2717 tool-output redaction FAILED \u2014 a secret would reach the model\n");
      ok = false;
    }
    if (batchWired) {
      const batch = runHook("post-tool-batch", {
        hook_event_name: "PostToolBatch",
        cwd: tmpHome,
        tool_calls: [{ tool_name: "Bash", tool_input: { command: "env" }, tool_response: `Exit code 1
TOKEN=${fake}` }]
      });
      if (batch.continue === false && !JSON.stringify(batch).includes(fake)) {
        io.stdout("  \u2713 a secret printed by a FAILED command stops the turn before it is sent\n");
      } else {
        io.stdout("  \u2717 failed-command check FAILED \u2014 the output of a failed tool call would reach the model\n");
        ok = false;
      }
    } else {
      io.stdout("  \u2013 the output of a FAILED command is NOT checked: that hook is not installed for this Claude Code (see above)\n");
    }
    const cleanRaw = spawnHook(
      "claude-code",
      "pre-tool-use",
      { hook_event_name: "PreToolUse", cwd: tmpHome, tool_name: "Bash", tool_input: { command: "ls" } },
      env
    ).trim();
    let cleanOk = false;
    try {
      cleanOk = cleanRaw.startsWith("{") && !("permissionDecision" in (JSON.parse(cleanRaw).hookSpecificOutput ?? {}));
    } catch {
      cleanOk = false;
    }
    if (cleanOk) {
      io.stdout("  \u2713 an ordinary tool call emits JSON that defers to the normal permission flow (never empty stdout)\n");
    } else {
      io.stdout("  \u2717 clean pre-tool-use FAILED \u2014 empty hook output would force a permission prompt on every tool call (claude-code#77782)\n");
      ok = false;
    }
    const denied = runHook("pre-tool-use", { hook_event_name: "PreToolUse", cwd: tmpHome, tool_name: "Read", tool_input: { file_path: "~/.ssh/id_rsa" } });
    if (denied?.hookSpecificOutput?.permissionDecision === "deny") {
      io.stdout("  \u2713 reading a sensitive path (~/.ssh/id_rsa) is denied\n");
    } else {
      io.stdout("  \u2717 sensitive-path deny FAILED \u2014 a key file could reach the model\n");
      ok = false;
    }
  } catch (err) {
    io.stdout(`  \u2717 could not run the wired hook: ${err instanceof Error ? err.message.split("\n")[0] : "unknown"}
`);
    ok = false;
  } finally {
    rmSync8(tmpHome, { recursive: true, force: true });
  }
  return ok;
}
function codexWiringComplete(state) {
  return state.feature && state.expected >= CODEX_HOOK_COUNT && state.trusted === state.expected;
}
function verifyCodexWiring(io) {
  const state = codexWiringStatus(codexHome());
  if (!codexWiringComplete(state)) {
    io.stdout(
      `  \u2717 codex: expected ${CODEX_HOOK_COUNT} enabled, trusted hooks (found ${state.trusted}/${state.expected}); run install --codex to repair wiring.
`
    );
    return false;
  }
  const fake = "ghp_" + ["aB3dE6", "gH9jK2", "mN5pQ8", "sT1vW4", "yZ7bC0", "dF6hJ9"].join("");
  const tmpHome = mkdtempSync2(join17(tmpdir3(), "secretgate-verify-codex-"));
  const env = { ...process.env, SECRETGATE_HOME: tmpHome };
  delete env.SECRETGATE_DISABLE;
  const runHook = (event, payload) => {
    const out = spawnHook("codex", event, payload, env);
    return out.trim() ? JSON.parse(out) : {};
  };
  let ok = true;
  try {
    const block = runHook("user-prompt-submit", { hook_event_name: "UserPromptSubmit", cwd: tmpHome, prompt: `deploy with ${fake}` });
    if (block.decision === "block" && !JSON.stringify(block).includes(fake)) {
      io.stdout("  \u2713 codex: a secret pasted in a prompt is blocked (and the raw value is not echoed)\n");
    } else {
      io.stdout("  \u2717 codex prompt block FAILED \u2014 a pasted secret would reach the model\n");
      ok = false;
    }
    const post = runHook("post-tool-use", {
      hook_event_name: "PostToolUse",
      cwd: tmpHome,
      tool_name: "Bash",
      tool_input: { command: "env" },
      tool_response: `PATH=/bin
TOKEN=${fake}
`
    });
    if (post.decision === "block" && String(post.reason).includes("SECRETGATE_") && !JSON.stringify(post).includes(fake)) {
      io.stdout("  \u2713 codex: a secret in tool output is replaced with a redacted result before model context\n");
    } else {
      io.stdout("  \u2717 codex tool-output replacement FAILED \u2014 a secret would reach the model\n");
      ok = false;
    }
    const denied = runHook("pre-tool-use", {
      hook_event_name: "PreToolUse",
      cwd: tmpHome,
      tool_name: "Bash",
      tool_input: { command: "cat ~/.ssh/id_rsa" }
    });
    if (denied.hookSpecificOutput?.permissionDecision === "deny") {
      io.stdout("  \u2713 codex: a shell command reading a sensitive path (~/.ssh/id_rsa) is denied\n");
    } else {
      io.stdout("  \u2717 codex sensitive-path deny FAILED \u2014 a key file could reach the model\n");
      ok = false;
    }
  } catch (err) {
    io.stdout(`  \u2717 could not run the wired Codex hook: ${err instanceof Error ? err.message.split("\n")[0] : "unknown"}
`);
    ok = false;
  } finally {
    rmSync8(tmpHome, { recursive: true, force: true });
  }
  return ok;
}
async function cmdVerifyOpencode(args, io) {
  const [file] = args;
  if (!file) {
    io.stderr("usage: secretgate __verify-opencode <plugin file>\n");
    return 2;
  }
  try {
    const plugin = (await import(pathToFileURL2(resolve8(file)).href)).default;
    if (typeof plugin?.setup !== "function" || typeof plugin?.id !== "string") {
      throw new Error("plugin does not export an { id, setup } definition");
    }
    const registered = {};
    const hook = async (name, callback) => {
      registered[name] = callback;
    };
    await plugin.setup({ location: { directory: process.cwd() }, session: { hook, get: async () => ({}) }, tool: { hook } });
    const fake = "ghp_" + ["aB3dE6", "gH9jK2", "mN5pQ8", "sT1vW4", "yZ7bC0", "dF6hJ9"].join("");
    const prompt = { text: fake, files: [] };
    await registered.prompt({ sessionID: "verify", prompt });
    const token = String(prompt.text);
    if (!token.startsWith("SECRETGATE_")) throw new Error("prompt redaction failed");
    const result = { content: [{ type: "text", text: fake }] };
    await registered["execute.after"]({ tool: "mcp_verify", sessionID: "verify", status: "completed", input: {}, result });
    if (JSON.stringify(result).includes(fake)) throw new Error("MCP redaction failed");
    const patch = { patchText: token };
    await registered["execute.before"]({ tool: "apply_patch", sessionID: "verify", input: patch });
    if (patch.patchText !== fake) throw new Error("patch restore failed");
  } catch (err) {
    io.stderr(`opencode verification failed: ${err instanceof Error ? err.message : String(err)}
`);
    return 1;
  }
  return 0;
}
function verifyOpencodeBundle(io) {
  const scratch = mkdtempSync2(join17(tmpdir3(), "secretgate-verify-opencode-"));
  const plugin = opencodePluginFile(opencodeConfigDir());
  const verificationModule = join17(scratch, "secretgate.mjs");
  try {
    copyFileSync5(plugin, verificationModule);
    const env = { ...process.env, SECRETGATE_HOME: scratch, SECRETGATE_DISABLE: "0" };
    const self = runningInvocation();
    execFileSync(self.file, [...self.args, "__verify-opencode", verificationModule], { cwd: scratch, env, stdio: "pipe", timeout: 15e3 });
    io.stdout("  \u2713 opencode: installed plugin passes prompt, MCP and patch-restore checks.\n");
    return true;
  } catch {
    io.stdout("  \u2717 opencode: installed plugin verification failed; reinstall and retry.\n");
    return false;
  } finally {
    rmSync8(scratch, { recursive: true, force: true });
  }
}
async function cmdInit(args, io) {
  let flags;
  const explicit = args.some((a) => a.startsWith("--") && a !== "--project");
  if (explicit) {
    const parsed = parseAgentFlags(args, io);
    if (!parsed) return 2;
    flags = parsed;
  } else {
    flags = detectAgents();
    flags.project = args.includes("--project");
    if (!flags.claudeCode && !flags.codex && !flags.opencode) {
      io.stdout("secretgate: no agent config found \u2014 defaulting to Claude Code.\n");
      flags.claudeCode = true;
    } else {
      const found = [flags.claudeCode && "Claude Code", flags.codex && "Codex", flags.opencode && "OpenCode"].filter(Boolean).join(", ");
      io.stdout(`secretgate: detected ${found} \u2014 wiring ${found === "Claude Code" ? "it" : "them"}.
`);
    }
  }
  io.stdout("\n== install ==\n");
  const outcome = installForAgents(flags, io);
  io.stdout("\n== verify installed adapters (local checks, no model request) ==\n");
  let ok = true;
  if (outcome.installed.claudeCode) ok = verifyClaudeCodeWiring(io, claudeCodeBatchHookWired(readJsonSafe(claudeSettingsPath(flags.project)))) && ok;
  if (outcome.installed.codex) ok = verifyCodexWiring(io) && ok;
  if (outcome.installed.opencode) ok = verifyOpencodeBundle(io) && ok;
  if (!outcome.installed.claudeCode && !outcome.installed.codex && !outcome.installed.opencode) {
    io.stdout("  (nothing installed to verify)\n");
    ok = false;
  }
  for (const e of outcome.errors) io.stdout(`  \u2717 ${e}
`);
  io.stdout("\n");
  if (ok && outcome.errors.length === 0) {
    io.stdout("secretgate installed; local checks passed. Restart each agent to load the hooks. These checks do not certify an already-running session.\n");
    return 0;
  }
  io.stderr("secretgate: some agents did not install/verify cleanly \u2014 review the messages above, then re-run `secretgate init`.\n");
  return 1;
}
async function cmdUninstall(args, io) {
  const flags = parseAgentFlags(args, io);
  if (!flags) return 2;
  try {
    if (flags.claudeCode) {
      if (flags.project && projectSettingsAliasesGlobal()) {
        io.stdout("claude-code: note \u2014 the current directory is your home directory, so --project resolves to the GLOBAL settings file.\n");
      }
      const r = uninstallClaudeCode({ settingsPath: claudeSettingsPath(flags.project) });
      io.stdout(`claude-code: ${r.changed ? "unwired" : "nothing to remove"} (${r.path})
`);
    }
    if (flags.opencode) {
      const r = uninstallOpencode({ configDir: opencodeConfigDir() });
      io.stdout(`opencode: ${r.changed ? "unwired" : "nothing to remove"} (${r.path})
`);
    }
    if (flags.codex) {
      const r = uninstallCodex({ codexDir: codexHome() });
      io.stdout(`codex: ${r.hooks.changed || r.configChanged ? "unwired" : "nothing to remove"} (${codexHome()})
`);
    }
  } catch (err) {
    if (err instanceof SettingsParseError || err instanceof SettingsLinkError) {
      io.stderr(`${err.message}
`);
      return 2;
    }
    throw err;
  }
  io.stdout("secretgate: the vault (~/.secretgate) is kept \u2014 remove it manually if you want the mappings gone.\n");
  return 0;
}
function readJsonSafe(path) {
  try {
    return JSON.parse(readFileSync14(path, "utf8"));
  } catch {
    return void 0;
  }
}
function hookCommands(settings, agent) {
  if (!settings?.hooks) return [];
  const commands2 = [];
  for (const groups of Object.values(settings.hooks)) {
    if (!Array.isArray(groups)) continue;
    for (const g of groups) for (const h of Array.isArray(g?.hooks) ? g.hooks : []) if (isSecretgateHook(h?.command, agent)) commands2.push(h.command);
  }
  return commands2;
}
function reportPinned(hookCommandList, io) {
  const home = defaultVaultHome();
  const used = new Set(hookCommandList.map(hookProgram));
  const binary = pinnedBinaryPath(home);
  const bundle = pinnedBundlePath(home);
  const refresh = (v, path) => v === VERSION ? "" : used.size > 0 && !used.has(path) ? " \u2014 no wired hook runs it" : ` \u2014 CLI is v${VERSION}, re-run \`secretgate init\` to refresh`;
  if (existsSync9(binary)) {
    let v = "unknown";
    try {
      v = execFileSync(binary, ["--version"], { encoding: "utf8", timeout: 5e3, stdio: ["ignore", "pipe", "ignore"] }).trim() || v;
    } catch {
      v = "unknown \u2014 it did not run";
    }
    io.stdout(`binary    pinned at ${binary} (v${v}${refresh(v, binary)})
`);
  }
  if (existsSync9(bundle)) {
    const v = /VERSION = "([^"]+)"/.exec(readFileSync14(bundle, "utf8"))?.[1] ?? "unknown";
    io.stdout(`bundle    pinned at ${bundle} (v${v}${refresh(v, bundle)})
`);
  }
  if (hookCommandList.length > 0 && !existsSync9(binary) && !existsSync9(bundle)) io.stdout("bundle    not pinned yet (run `secretgate init`)\n");
}
function reportMissingPrograms(commands2, label, io) {
  const missing = new Set(commands2.map(hookProgram).filter((p) => !!p && isAbsolute6(p) && !existsSync9(p)));
  for (const p of missing) io.stdout(`${label}!! hooks run ${p}, which is MISSING \u2014 run \`secretgate init\` to re-pin it
`);
  const runtimes = new Set(commands2.map(hookRuntime).filter((r) => r !== void 0));
  for (const r of runtimes) {
    if (isAbsolute6(r) ? !existsSync9(r) : !onPath(r))
      io.stdout(
        `${label}!! hooks start ${r}, which is NOT FOUND${isAbsolute6(r) ? "" : " on PATH"} \u2014 run \`secretgate init\` to wire this node by its absolute path
`
      );
    else if (!isAbsolute6(r))
      io.stdout(`${label}hooks start a bare \`${r}\`: an agent launched without your shell's PATH may not find it \u2014 re-run \`secretgate init\`
`);
  }
}
function onPath(name) {
  const exts = process.platform === "win32" ? ["", ".exe", ".cmd"] : [""];
  return (process.env.PATH ?? "").split(delimiter3).some((dir) => dir !== "" && exts.some((e) => existsSync9(join17(dir, name + e))));
}
async function cmdStatus(_args, io) {
  io.stdout(`secretgate ${VERSION}

`);
  const here = disableState({ cwd: process.cwd(), sessionId: currentSession(process.cwd()) });
  if (here.disabled) {
    io.stdout(`!! DISABLED here \u2014 ${describeDisable(here)}
`);
    io.stdout(`!! nothing is being scanned here. Re-enable: ${here.scope === "env" ? "unset SECRETGATE_DISABLE" : "`secretgate enable`"}
`);
  }
  const pauses = activePauses().filter((p) => !(p.scope === here.scope && p.target === here.target));
  for (const p of pauses) {
    const bound = p.until ? ` until ${p.until}` : p.lifetime ? " (until the session ends)" : " (no expiry)";
    io.stdout(`!! also paused: ${p.scope} ${p.target}${bound}
`);
  }
  if (here.disabled || pauses.length > 0) io.stdout("\n");
  const ccScopes = [["global ", claudeSettingsPath(false)]];
  if (!projectSettingsAliasesGlobal()) ccScopes.push(["project", claudeSettingsPath(true)]);
  const codexHooks = readJsonSafe(join17(codexHome(), "hooks.json"));
  const codexCommands = hookCommands(codexHooks, "codex");
  reportPinned([...ccScopes.flatMap(([, path]) => hookCommands(readJsonSafe(path), "claude-code")), ...codexCommands], io);
  const ccVersion = ccScopes.some(([, path]) => hookCommands(readJsonSafe(path), "claude-code").length > 0) ? claudeCodeVersion() : void 0;
  for (const [label, path] of ccScopes) {
    const settings = readJsonSafe(path);
    const ccCommands = hookCommands(settings, "claude-code");
    const wired = ccCommands.length;
    const deny2 = Array.isArray(settings?.permissions?.deny) ? settings.permissions.deny : [];
    const denyRules = deny2.filter((d) => typeof d === "string");
    const denies = denyRules.filter((d) => d.startsWith("Read(")).length;
    io.stdout(`claude-code ${label}  ${wired > 0 ? `wired (${wired} hooks, ${denies} Read deny rules)` : "not wired"}  ${path}
`);
    reportMissingPrograms(ccCommands, `claude-code ${label}  `, io);
    if (wired > 0 && !claudeCodeMatcherCurrent(settings))
      io.stdout(`claude-code ${label}  outdated tool matcher (Glob/LS/NotebookRead/MCP not checked) \u2014 run \`secretgate init\` to update
`);
    if (wired > 0 && !claudeCodeBatchHookWired(settings))
      io.stdout(
        `claude-code ${label}  no PostToolBatch hook (the output of a FAILED tool call is not checked) \u2014 ${claudeCodeTakesBatchHook(ccVersion) ? "run `secretgate init` to add it" : batchHookAbsence(ccVersion)}
`
      );
    const ccKnown = claudeCodeVersionOf(ccVersion);
    if (wired > 0 && claudeCodeBatchHookWired(settings) && ccKnown && !claudeCodeTakesBatchHook(ccVersion))
      io.stdout(
        `claude-code ${label}  !! this file names the PostToolBatch hook, and Claude Code ${ccKnown.join(".")} ignores the WHOLE settings file for it: NO hook runs \u2014 run \`secretgate init\` (it takes the entry out) or upgrade Claude Code to ${BATCH_HOOK_MIN_VERSION} or later
`
      );
    const owned = readJsonSafe(`${path}.secretgate-ownership.json`)?.deny;
    const retired = retiredRulesToRemove(denyRules, Array.isArray(owned) ? owned.filter((r) => typeof r === "string") : []);
    if (retired.length > 0)
      io.stdout(
        `claude-code ${label}  ${retired.length} old deny rule(s) (${retired.slice(0, 2).join(", ")}\u2026) block test fixtures \u2014 run \`secretgate init\` to remove them
`
      );
  }
  io.stdout(
    "claude-code note: @file mentions bypass tool hooks; the prompt hook checks every @path instead (sensitive files and scope), backed by the Read deny rules.\n"
  );
  const cfg = loadConfig(process.cwd());
  if (cfg.error) io.stdout(`project   !! ${cfg.error.file} is invalid (${cfg.error.message}) \u2014 tool calls are refused until it is fixed
`);
  for (const s of cfg.scopes)
    io.stdout(
      `scope     active from ${s.file}: allow ${s.allow ? s.allow.join(", ") : "(all)"}${s.deny?.length ? `; deny ${s.deny.join(", ")}` : ""}; bash ${s.bash}${here.disabled && !here.includesScope ? " (still enforced while disabled)" : here.includesScope ? " \u2014 LIFTED by the current pause" : ""}
`
    );
  for (const f of cfg.untrusted) io.stdout(`project   allowlist in ${f} is NOT trusted \u2014 the hooks ignore it until you run \`secretgate trust\`
`);
  const codexWired = codexCommands.length;
  const codexState = codexWiringStatus(codexHome());
  const codexFeature = codexState.feature;
  io.stdout(
    `codex     ${codexWired > 0 && codexFeature ? `wired (${codexWired} hooks, feature gate on)` : codexWired > 0 ? "hooks present but [features] hooks = true is MISSING" : "not wired"}  ${codexHome()}
`
  );
  if (codexWired > 0)
    io.stdout(
      `codex     trusted and enabled: ${codexState.trusted}/${codexState.expected}; ${codexWiringComplete(codexState) ? "definitions match" : "re-run install --codex"}
`
    );
  if (codexWired > 0) io.stdout("codex     output protection: PostToolUse block-and-replace (native output rewrite is still unsupported).\n");
  reportMissingPrograms(codexCommands, "codex     ", io);
  const ocPlugin = opencodePluginFile(opencodeConfigDir());
  const ocPinned = ["opencode.json", "opencode.jsonc"].some((name) => {
    const read = readJsonFile(join17(opencodeConfigDir(), name));
    const plugin = read.ok ? read.value?.plugin : void 0;
    return Array.isArray(plugin) && plugin.some((p) => typeof p === "string" && /^secretgate@/.test(p));
  });
  io.stdout(`opencode  ${existsSync9(ocPlugin) ? `wired (plugin file)` : ocPinned ? "wired (opencode.json npm pin)" : "not wired"}  ${opencodeConfigDir()}
`);
  const gl = gitleaksPath();
  const hybridOff = cfg.hybrid === "off";
  io.stdout(
    `engines   built-in JS rules${gl ? hybridOff ? ` (gitleaks at ${gl} is switched off: config hybrid = "off")` : ` + gitleaks binary in \`scan\` (${gl})` : " (gitleaks binary not found \u2014 `scan` runs the JS engine only)"}
`
  );
  if (cfg.verifier.enabled || cfg.verifier.invalid) io.stdout((await Promise.resolve().then(() => (init_cli(), cli_exports))).statusLine(cfg.verifier));
  else io.stdout("verifier  off (experimental, opt-in: `secretgate verifier` for details)\n");
  const vault = new Vault();
  const entries = vault.list();
  io.stdout(`vault     ${defaultVaultHome()} \u2014 ${entries.length} placeholder(s)`);
  try {
    const mode = statSync6(join17(defaultVaultHome(), "vault.json")).mode & 511;
    io.stdout(mode === 384 ? "\n" : ` \u2014 WARNING: vault.json is ${mode.toString(8)}, expected 600
`);
  } catch {
    io.stdout(" (no vault file yet)\n");
  }
  return 0;
}
var commands = {
  init: cmdInit,
  scan: cmdScan,
  pipe: cmdPipe,
  allow: cmdAllow,
  vault: cmdVault,
  trust: cmdTrust,
  scope: cmdScope,
  disable: cmdDisable,
  enable: cmdEnable,
  install: cmdInstall,
  uninstall: cmdUninstall,
  status: cmdStatus,
  verifier: async (args, io) => (await Promise.resolve().then(() => (init_cli(), cli_exports))).cmdVerifier(args, io),
  // Internal: the verifier's child process (src/verifier/child.ts).
  "__verifier-job": async (_args, io) => (await Promise.resolve().then(() => (init_job(), job_exports))).cmdVerifierJob(() => readIoStdin(io), io.stdout),
  hook: cmdHook,
  "__verify-opencode": cmdVerifyOpencode
};
async function run(argv, io) {
  const [first, ...rest] = argv;
  if (first === "--version" || first === "-v") {
    io.stdout(`${VERSION}
`);
    return 0;
  }
  if (first === "--help" || first === "-h") {
    io.stdout(USAGE2);
    return 0;
  }
  if (!first) {
    io.stderr(USAGE2);
    return 2;
  }
  const command = commands[first];
  if (!command) {
    io.stderr(`Unknown command: ${first}

${USAGE2}`);
    return 2;
  }
  return command(rest, io);
}

// src/main.ts
run(process.argv.slice(2), {
  stdout: (s) => process.stdout.write(s),
  stderr: (s) => process.stderr.write(s)
}).then((code) => {
  process.exitCode = code;
});
