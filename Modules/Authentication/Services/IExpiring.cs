namespace ConnectSecureMcp.Modules.Authentication.Services;

internal interface IExpiring {
    long Expires { get; }
}
