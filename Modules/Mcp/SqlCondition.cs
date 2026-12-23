using System.Globalization;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

/// <summary>
/// Builds the SQL-like <c>condition</c> ConnectSecure's list endpoints take. Column names are always constants from this
/// server's code; every value goes through here so a caller can't change the query.
/// </summary>
internal sealed class SqlCondition {
    private const int MaxTextChars = 500;
    private readonly List<string> _parts = [];

    internal SqlCondition Equal(string column, long? value) {
        if (value is { } n) {
            _parts.Add(string.Create(CultureInfo.InvariantCulture, $"{column}={n}"));
        }
        return this;
    }

    internal SqlCondition Equal(string column, string? value) {
        if (ConnectSecureMcpTools.Blank(value) is { } text) {
            _parts.Add($"{column}={Quote(text)}");
        }
        return this;
    }

    internal SqlCondition Equal(string column, bool? value) {
        if (value is { } flag) {
            _parts.Add($"{column}={(flag ? "true" : "false")}");
        }
        return this;
    }

    internal SqlCondition AtLeast(string column, double? value) {
        if (value is { } n) {
            _parts.Add(double.IsFinite(n)
                ? string.Create(CultureInfo.InvariantCulture, $"{column}>={n:0.######}")
                : throw new ToolInputException("a minimum must be a number"));
        }
        return this;
    }

    internal SqlCondition In(string column, IEnumerable<long> values) {
        _parts.Add($"{column} in ({string.Join(',', values.Select(v => v.ToString(CultureInfo.InvariantCulture)))})");
        return this;
    }

    internal SqlCondition In(string column, IReadOnlyCollection<string>? values) {
        if (values is { Count: > 0 }) {
            _parts.Add($"{column} in ({string.Join(',', values.Select(Quote))})");
        }
        return this;
    }

    internal SqlCondition Contains(string? text, params string[] columns) {
        if (ConnectSecureMcpTools.Blank(text) is { } needle) {
            var pattern = Quote("%" + needle
                .Replace("\\", "\\\\", StringComparison.Ordinal)
                .Replace("%", "\\%", StringComparison.Ordinal)
                .Replace("_", "\\_", StringComparison.Ordinal) + "%");
            _parts.Add($"({string.Join(" OR ", columns.Select(c => $"{c} ILIKE {pattern}"))})");
        }
        return this;
    }

    public override string ToString() => string.Join(" and ", _parts);

    internal static string Quote(string value) {
        if (value.Length > MaxTextChars || value.Any(char.IsControl)) {
            throw new ToolInputException($"filter text must be at most {MaxTextChars} characters, without control characters");
        }
        return "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
    }
}
