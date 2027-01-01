/// The user a verified certificate belongs to.
pub struct User {
    pub id: String,
}

impl User {
    /// The name of the user in policies and in the ownership table.
    pub fn principal(&self) -> String {
        format!("Account#{}", self.id)
    }
}
