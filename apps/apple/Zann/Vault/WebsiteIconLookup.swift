import Foundation
import ZannCoreKit

/// A lookup belongs to one picker presentation. Editing the address
/// invalidates the old selection and cancels work for the previous address.
@MainActor
final class WebsiteIconLookup: ObservableObject {
    typealias Fetch = @Sendable (String, SessionOperationFfi) throws -> [WebsiteIconFfi]

    @Published var address: String {
        didSet { if address != oldValue { cancel() } }
    }
    @Published private(set) var choices: [WebsiteIconFfi] = []
    @Published private(set) var loading = false
    @Published private(set) var failure: Error?
    @Published var selection = 0

    private let fetch: Fetch
    private var operation: SessionOperationFfi?

    init(address: String, fetch: @escaping Fetch = { try downloadWebsiteIcons(address: $0, operation: $1) }) {
        self.address = address
        self.fetch = fetch
    }

    var selected: Data? {
        choices.indices.contains(selection) ? choices[selection].pixels : nil
    }

    var errorKey: String? {
        guard let failure else { return nil }
        switch failure as? WebsiteIconError {
        case .InvalidAddress: return "create.iconInvalid"
        case .NoIcon: return "create.iconMissing"
        case .Timeout: return "create.iconTimeout"
        case .Cancelled: return nil
        default: return "create.iconUnavailable"
        }
    }

    func cancel() {
        operation?.cancel()
        operation = nil
        loading = false
        choices = []
        selection = 0
        failure = nil
    }

    func find() async {
        guard !loading, !Task.isCancelled else { return }
        cancel()
        let pending: SessionOperationFfi
        switch Result(catching: { try SessionOperationFfi(timeoutMs: 15_000) }) {
        case .success(let op): pending = op
        case .failure(let error): failure = error; return
        }
        operation = pending
        loading = true
        let input = address
        let fetch = fetch
        let result = await withTaskCancellationHandler {
            await BlockingCore.run { Result { try fetch(input, pending) } }
        } onCancel: {
            pending.cancel()
        }
        guard operation === pending else { return }
        operation = nil
        loading = false
        guard !Task.isCancelled else { return }
        switch result {
        case .success(let icons): choices = icons
        case .failure(let error): failure = error
        }
    }
}
